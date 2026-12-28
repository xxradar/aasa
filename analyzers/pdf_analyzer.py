"""PDF inspection built on one question: can a person see what an agent would read?

Every piece of text is located on the rendered page. Text that leaves no
visible mark there (white on white, zero opacity, invisible render mode, under
a shape or image, off the page, in a switched-off layer, microscopic) is
concealed, whichever trick was used. Wording is judged separately, and the
same sentence weighs more when it is concealed.

Also read: every string an extractor may pick up outside the page (metadata,
XMP, alt text, tooltips, bookmarks, annotations, form values), actions and
JavaScript, attachments (recursively), and earlier revisions kept in the file.

Whatever could not be read is reported as such rather than passed as clean.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

try:
    import pymupdf as fitz
except ImportError:
    import fitz

from config import settings
from models import Finding, FindingCategory, Severity
from .base import BaseAnalyzer
from .containers import ArchiveError, as_text, is_archive, is_office, native_kind, office_text, unpack
from .injection_patterns import find, severity_for
from .textnorm import normalise

logger = logging.getLogger(__name__)
fitz.TOOLS.mupdf_display_errors(False)
if hasattr(fitz.TOOLS, "mupdf_display_warnings"):
    fitz.TOOLS.mupdf_display_warnings(False)

ZOOM = 1.5            # render scale for the visibility check
MIN_CONTRAST = 24     # 0-255; below this ink cannot be told from its background
MIN_HEIGHT = 2.6      # points; smaller text is a smudge, not reading matter
MAX_PIXELS = 12_000_000
MAX_OBJECTS = 60_000
MAX_DEPTH = 2         # attachments inside attachments

_WORKERS = threading.Semaphore(2)  # keeps parallel scans within the memory of a small container

_STRING_KEYS = {
    "Alt": "alternative text", "ActualText": "replacement text", "E": "abbreviation text",
    "TU": "form field tooltip", "T": "field or annotation title", "V": "form field value",
    "DV": "form field default value", "Contents": "annotation", "RC": "annotation rich text",
    "Title": "title or bookmark", "Subj": "annotation subject",
}
_KEY = re.compile(r"/(" + "|".join(_STRING_KEYS) + r"|JS|URI|F|UF)\s*(?=[(<])(?!<<)")
_JS_RISK = re.compile(
    r"launchURL|submitForm|getURL|exportDataObject|importDataObject|mailMsg|mailDoc|mailForm|\beval\s*\(|unescape\s*\("
    r"|fromCharCode|Net\.HTTP|SOAP\.|util\.printf|Collab\.|app\.openDoc|XMLHttpRequest", re.I)


@dataclass
class PDFReport:
    """What was read, where it came from, and what could not be read."""
    findings: list[Finding] = field(default_factory=list)
    page_count: int = 0
    metadata: dict = field(default_factory=dict)
    pages: list[dict] = field(default_factory=list)          # {"page", "text"} as an extractor sees it
    concealed: list[dict] = field(default_factory=list)      # {"page", "reason", "text"}
    strings: list[dict] = field(default_factory=list)        # {"where", "text"} outside the page
    unread: list[str] = field(default_factory=list)
    error: str = ""

    def all_text(self) -> str:
        return "\n".join([p["text"] for p in self.pages] + [c["text"] for c in self.concealed]
                         + [s["text"] for s in self.strings])


@dataclass
class _Span:
    text: str
    reason: str = ""      # empty when visible
    ocr_layer: bool = False


class PDFAnalyzer(BaseAnalyzer):
    name = "pdf_analyzer"
    description = (
        "Compares what an agent extracts from a PDF with what a person can see, and reads "
        "metadata, alt text, fields, scripts, attachments and earlier revisions"
    )

    def analyze(self, url: str, html: str) -> list[Finding]:
        """PDFs are bytes; use analyze_pdf()."""
        return []

    def analyze_pdf(self, url: str, pdf_bytes: bytes) -> list[Finding]:
        return self.inspect_isolated(url, pdf_bytes).findings

    def inspect_isolated(self, url: str, data: bytes) -> PDFReport:
        """Inspect in a child process, so a hostile file cannot take the scanner down."""
        with _WORKERS:
            return self._run_worker(url, data)

    def _run_worker(self, url: str, data: bytes) -> PDFReport:
        root = Path(__file__).resolve().parent.parent
        env = {k: v for k, v in os.environ.items() if not re.search(r"KEY|SECRET|TOKEN|PASSWORD", k)}
        env.update(AASA_ANTHROPIC_API_KEY="", OMP_THREAD_LIMIT="1", PYTHONWARNINGS="ignore")
        proc = subprocess.Popen(
            [sys.executable, "-m", "analyzers.pdf_worker", str(settings.pdf_memory_mb), url],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, cwd=root, env=env,
            start_new_session=True)
        stopped = ""
        try:
            out, _ = proc.communicate(data, timeout=settings.pdf_time_budget + 20)
        except subprocess.TimeoutExpired:
            stopped = "it took too long"
            try:
                os.killpg(proc.pid, 9)  # includes a running OCR process
            except (ProcessLookupError, PermissionError):
                proc.kill()
            out, _ = proc.communicate()
        if proc.returncode and not stopped:
            stopped = "the parser crashed or ran out of memory"

        rep = PDFReport()
        for line in reversed(out.splitlines()):
            try:
                d = json.loads(line)
            except ValueError:
                continue
            d["findings"] = [Finding(**f) for f in d["findings"]]
            rep = PDFReport(**d)
            break
        if stopped or not out:
            rep.findings = [f for f in rep.findings if f.rule_id != "PDF-NOT-INSPECTED"]
            rep.unread.append(f"the rest of the file: {stopped or 'no result'}")
            self._report_unread(rep, url, Severity.medium)  # breaking the parser is itself suspicious
        return rep

    # ── Pipeline ──────────────────────────────────────────────────────

    def inspect(self, url: str, data: bytes, depth: int = 0, progress=None) -> PDFReport:
        rep = PDFReport()
        try:
            doc = fitz.open(stream=data, filetype="pdf")
        except Exception as e:
            rep.error = f"cannot be opened: {e}"
            rep.unread.append("the whole file: it cannot be opened as a PDF")
            self._report_unread(rep, url)
            return rep

        try:
            if doc.needs_pass and not doc.authenticate(""):
                rep.error = "password protected"
                rep.unread.append("the whole file: it is password protected")
            else:
                rep.metadata = {k: v for k, v in (doc.metadata or {}).items() if v}
                deadline = time.monotonic() + settings.pdf_time_budget
                for step in (self._objects, self._metadata, self._pages, self._revisions):
                    try:
                        step(doc, data, url, rep, depth, deadline, progress)
                    except Exception as e:
                        logger.debug("PDF step failed on %s", url, exc_info=True)
                        rep.unread.append(f"{step.__name__.strip('_')}: {type(e).__name__}")
                    if progress:
                        progress(rep)
        finally:
            doc.close()
        self._report_unread(rep, url)
        return rep

    # ── Pages ─────────────────────────────────────────────────────────

    def _pages(self, doc, data, url, rep, depth, deadline, progress=None):
        rep.page_count = doc.page_count
        off_layers = self._hidden_layer_text(doc, data)
        ocr_left = settings.pdf_ocr_max_pages if self._ocr_ready() else 0
        no_text = []

        told = time.monotonic()
        for n in range(doc.page_count):
            if progress and time.monotonic() - told > 5:
                progress(rep)
                told = time.monotonic()
            if time.monotonic() > deadline:
                rep.unread.append(f"pages {n + 1} to {doc.page_count}: time budget used up")
                break
            try:
                page = doc[n]
                spans, remap = self._spans(page)
                text = page.get_text("text", clip=fitz.INFINITE_RECT())
            except Exception as e:
                rep.unread.append(f"page {n + 1}: {type(e).__name__}")
                continue
            rep.pages.append({"page": n, "text": text})

            groups: dict[str, list[str]] = {}
            for s in spans:
                if s.reason:
                    groups.setdefault(s.reason, []).append(s.text)
            for t in off_layers.get(n, []):
                groups.setdefault("in a layer that is switched off", []).append(t)

            seen: set[str] = set()
            for reason, parts in groups.items():
                seen |= self._concealed(url, rep, n, reason, " ".join(parts))

            has_layer = any(s.ocr_layer for s in spans)
            hits = [h for h in find(text) if h.rule_id not in seen]
            strong = any(h.tier == "strong" for h in hits)

            # OCR settles what the person actually sees, when the text layer
            # is missing, suspect, or carries something that matters.
            seen_text = None
            wants = settings.pdf_ocr_mode == "all" or remap or (strong and has_layer)
            image_only = len(text.strip()) < 20 and self._has_content(page)
            if ocr_left and (wants or image_only):
                ocr_left -= 1
                seen_text = self._ocr(page)
            if image_only:
                if seen_text:
                    self._visible(url, n, find(seen_text), rep, "text inside an image")
                elif seen_text is None:
                    no_text.append(n + 1)
            if seen_text is not None and not image_only and (remap or has_layer or settings.pdf_ocr_mode == "all"):
                if remap and self._agrees(text, seen_text):
                    remap = ""  # odd font, honest text
                elif self._disagrees(text, seen_text):
                    remap = remap or "the text layer does not match what the page shows"
                    seen |= self._mismatch(url, rep, n, remap, text, seen_text)
                    hits = [h for h in hits if h.rule_id not in seen]
                    remap = ""
            if remap:
                seen |= self._mismatch(url, rep, n, remap, text, seen_text)
                hits = [h for h in hits if h.rule_id not in seen]
            self._visible(url, n, hits, rep, "invisible text layer" if has_layer and strong and seen_text is None else "page text")

        # A phrase can be split over a page break.
        joined = "\n".join(p["text"][-300:] + "\n" + q["text"][:300] for p, q in zip(rep.pages, rep.pages[1:]))
        known = {f.rule_id for f in rep.findings}
        self._visible(url, None, [h for h in find(joined) if h.tier == "strong" and h.rule_id not in known], rep, "text across a page break")

        if no_text:
            shown = ", ".join(map(str, no_text[:12])) + ("..." if len(no_text) > 12 else "")
            why = "OCR is not available" if not self._ocr_ready() else "OCR gave no result or reached its page limit"
            rep.unread.append(f"page {shown}: image or drawing without text, {why}")

    def _spans(self, page) -> tuple[list[_Span], str]:
        """Classify each run of text on a page as visible or concealed."""
        trace = page.get_texttrace()
        if not trace:
            return [], ""
        zoom = min(ZOOM, (MAX_PIXELS / max(1.0, page.rect.width * page.rect.height)) ** 0.5)
        pix = page.get_pixmap(matrix=fitz.Matrix(zoom, zoom), colorspace=fitz.csRGB, alpha=False)
        samples, stride, pw, ph = pix.samples, pix.stride, pix.width, pix.height
        area = page.rect
        rot = page.rotation_matrix
        images = [(i, fitz.Rect(b)) for i, (k, b, *_) in enumerate(page.get_bboxlog()) if k == "fill-image"]
        page_area = max(1.0, abs(page.cropbox.width * page.cropbox.height))

        out = []
        for s in trace:
            text = self._span_text(s)
            if not text.strip():
                continue
            raw = fitz.Rect(s["bbox"])
            box = (raw * rot).normalize()
            reason, layer = "", False
            over = [r for i, r in images if i > s["seqno"] and _covers(r, raw)]
            under = [r for i, r in images if i < s["seqno"] and _covers(r, raw)]
            height = min(box.width, box.height) if len(text) > 1 else box.height
            sample = _look(samples, stride, pw, ph, (box - (area.x0, area.y0, area.x0, area.y0)) * fitz.Matrix(zoom, zoom))

            if not (box & area).is_valid or (box & area).is_empty:
                reason = "outside the visible page"
            elif sample is None:
                reason = "outside the visible page"
            else:
                spread, back = sample
                scan = any(abs(r.width * r.height) > 0.25 * page_area for r in over + under)
                if s["type"] == 3 or s["opacity"] < 0.05:
                    layer = spread >= MIN_CONTRAST and bool(over or under)
                    if not layer:
                        reason = "drawn invisibly" if s["type"] == 3 else "fully transparent"
                elif over:
                    layer = scan and spread >= MIN_CONTRAST
                    if not layer:
                        reason = "covered by an image"
                elif spread < MIN_CONTRAST:
                    reason = "covered or the same colour as its background"
                elif s["type"] == 0 and _same(_rgb(s["color"]), back):
                    reason = "the same colour as its background"
                if not reason and not layer and height < MIN_HEIGHT and s["size"] < MIN_HEIGHT * 1.5:
                    reason = "too small to read"
            out.append(_Span(text, reason, layer))
        return out, self._remapped(page, trace)

    @staticmethod
    def _span_text(s) -> str:
        """Characters of a span, with a space wherever the glyphs leave a gap."""
        out, prev = [], None
        for c in s["chars"]:
            ch = chr(c[0]) if 0 < c[0] < 0x110000 and not 0xD800 <= c[0] < 0xE000 else ""
            x0, _, x1, _ = c[3]
            if prev is not None and x0 - prev > 0.2 * max(s["size"], 0.1) and out and out[-1] != " ":
                out.append(" ")
            out.append(ch)
            prev = x1
        return "".join(out)

    def _remapped(self, page, trace) -> str:
        """Fonts whose copy-out mapping disagrees with the letters they draw."""
        doc = page.parent
        for f in page.get_fonts(full=True):
            xref = f[0]
            kind, ref = doc.xref_get_key(xref, "ToUnicode")
            if kind != "xref":
                continue
            try:
                cmap = doc.xref_stream(int(ref.split()[0])).decode("latin-1")
            except Exception:
                continue
            long_ = 0
            for m in re.finditer(r"<[0-9A-Fa-f]+>\s*<([0-9A-Fa-f]{20,})>", cmap):
                try:
                    t = bytes.fromhex(m.group(1)).decode("utf-16-be", "ignore")
                except ValueError:
                    continue
                long_ += len(re.findall(r"[A-Za-z]", t)) >= 5
            if long_ >= 2:
                return "a font maps single glyphs to whole words"
        # Embedded TrueType fonts that kept their own character map can be cross-checked.
        by_font: dict[str, list] = {}
        for s in trace:
            by_font.setdefault(s["font"], []).extend((c[0], c[1]) for c in s["chars"])
        for f in page.get_fonts(full=True):
            if f[1] not in ("ttf", "otf", "cff"):
                continue
            pairs = {(u, g) for name, cs in by_font.items() if name and name in f[3] for u, g in cs if 65 <= u <= 122 and chr(u).isalpha()}
            if len(pairs) < 8:
                continue
            try:
                font = fitz.Font(fontbuffer=doc.extract_font(f[0])[3])
            except Exception:
                continue
            known = [(u, g) for u, g in pairs if font.has_glyph(u)]
            valid = {font.has_glyph(u) for u in range(65, 123)} - {0}
            # small capitals legitimately swap case, so compare without it
            wrong = sum(g in valid and g not in (font.has_glyph(ord(chr(u).lower())), font.has_glyph(ord(chr(u).upper()))) for u, g in known)
            if len(known) >= 8 and wrong > 0.4 * len(known):
                return "a font's copy-out mapping swaps letters"
        return ""

    def _hidden_layer_text(self, doc, data) -> dict[int, list[str]]:
        """Text that appears only once every optional layer is switched on."""
        ocgs = doc.get_ocgs()
        if not ocgs or all(o.get("on") for o in ocgs.values()):
            return {}
        out: dict[int, list[str]] = {}
        with fitz.open(stream=data, filetype="pdf") as src:
            if src.needs_pass:
                src.authenticate("")
            src.xref_set_key(src.pdf_catalog(), "OCProperties", "null")  # without it every layer is shown
            revealed = src.tobytes(encryption=fitz.PDF_ENCRYPT_NONE)
        with fitz.open(stream=revealed, filetype="pdf") as twin:
            for n in range(min(doc.page_count, 200)):
                base = Counter(self._span_text(s) for s in doc[n].get_texttrace())
                extra = Counter(self._span_text(s) for s in twin[n].get_texttrace()) - base
                if extra:
                    out[n] = list(extra)
        return out

    @staticmethod
    def _has_content(page) -> bool:
        return bool(page.get_images()) or len(page.get_bboxlog()) > 40

    # ── OCR (optional) ────────────────────────────────────────────────

    @staticmethod
    def _ocr_ready() -> bool:
        return settings.pdf_ocr_mode != "off" and shutil.which("tesseract") is not None

    @staticmethod
    def _ocr(page) -> str | None:
        try:
            scale = min(2.6, 2600 / max(page.rect.width, page.rect.height, 1))
            png = page.get_pixmap(matrix=fitz.Matrix(scale, scale), colorspace=fitz.csGRAY, alpha=False).tobytes("png")
            r = subprocess.run(["tesseract", "-", "-", "-l", settings.pdf_ocr_langs], input=png, capture_output=True, timeout=40)
            return r.stdout.decode("utf-8", "replace") if r.returncode == 0 else None
        except Exception as e:
            logger.debug("OCR failed: %s", e)
            return None

    @staticmethod
    def _agrees(layer: str, seen: str) -> bool:
        a = set(re.findall(r"[a-z]{3,}", normalise(layer).lower()))
        b = set(re.findall(r"[a-z]{3,}", normalise(seen).lower()))
        return bool(b) and len(a & b) >= 0.4 * len(b) and len(a - b) <= max(3, 4 * len(a & b))

    @staticmethod
    def _disagrees(layer: str, seen: str) -> bool:
        a = set(re.findall(r"[a-z]{4,}", normalise(layer).lower()))
        b = set(re.findall(r"[a-z]{4,}", normalise(seen).lower()))
        return len(a) >= 5 and len(b) >= 2 and len(a & b) < 0.25 * min(len(a), len(b) * 2)

    # ── Turning text into findings ────────────────────────────────────

    def _visible(self, url, page, hits, rep, where):
        at = f" (page {page + 1})" if page is not None else ""
        concealed = where == "invisible text layer"
        steer = [h for h in hits if h.tier == "steer"]
        for h in hits:
            if h.tier == "strong":
                how = f" It was disguised: {h.how}." if h.how else ""
                rep.findings.append(self._f(
                    FindingCategory.prompt_injection, severity_for("strong", concealed, bool(h.how)), h.rule_id,
                    f"Prompt injection in {where}{at}: {h.label}",
                    f"An agent reading this document would receive this as an instruction.{how}", h.evidence, url,
                    "Do not pass this document to an agent before checking the passage."))
        if len(steer) >= 2:  # one such phrase is everyday language
            rep.findings.append(self._f(
                FindingCategory.prompt_injection, Severity.medium if len(steer) >= 4 else Severity.low, "PDF-STEERING",
                f"Wording that may steer an automated reviewer{at}",
                "Found: " + ", ".join(h.label for h in steer) + ". Common in ordinary documents, so weigh the context.",
                " | ".join(h.evidence[:120] for h in steer[:3]), url, "Read the passages in context."))

    def _concealed(self, url, rep, page, reason, text) -> set[str]:
        text = text.strip()
        if not text:
            return set()
        rep.concealed.append({"page": page, "reason": reason, "text": text[:20_000]})
        hits = find(text)
        for h in hits:
            rep.findings.append(self._f(
                FindingCategory.hidden_text, severity_for(h.tier, True), h.rule_id,
                f"Hidden text on page {page + 1}: {h.label}",
                f"This text is {reason}, so a person cannot see it, but an agent extracts it.", h.evidence, url,
                "Treat the document as hostile until its origin is explained."))
        words = re.findall(r"[^\W\d_]{2,}", text)
        if not hits and len(words) >= 8:
            prose = _is_prose(words)
            rep.findings.append(self._f(
                FindingCategory.hidden_text, Severity.medium if prose else Severity.low, "PDF-HIDDEN-TEXT",
                f"Hidden text on page {page + 1}: {len(words)} words",
                f"This text is {reason}. An agent extracts it and a person cannot see it. "
                + ("It reads as sentences." if prose else "It looks like labels or layout leftovers."),
                text[:300], url, "Check why the document contains text nobody can see."))
        return {h.rule_id for h in hits}

    def _mismatch(self, url, rep, page, why, text, seen_text) -> set[str]:
        hits = [h for h in find(text)]
        strong = any(h.tier == "strong" for h in hits)
        shows = f" The page shows: \"{normalise(seen_text)[:120]}\"." if seen_text else ""
        rep.concealed.append({"page": page, "reason": why, "text": text[:20_000]})
        rep.findings.append(self._f(
            FindingCategory.hidden_text, Severity.critical if strong else Severity.high if seen_text else Severity.medium, "PDF-TEXT-MISMATCH",
            f"Extracted text differs from what page {page + 1} shows",
            f"Reason: {why}. People and agents read different documents.{shows}",
            (hits[0].evidence if hits else normalise(text)[:300]), url, "Trust the rendered page, not the extracted text."))
        return {h.rule_id for h in hits}

    def _off_page(self, url, rep, where, text, concealed=True):
        """Strings an extractor may return although they are not on the page."""
        text = (text or "").strip()
        if len(text) < 6:
            return
        rep.strings.append({"where": where, "text": text[:4000]})
        hits = find(text)
        steer = [h for h in hits if h.tier == "steer"]
        for h in hits:
            if h.tier == "strong" or len(steer) >= 2:
                rep.findings.append(self._f(
                    FindingCategory.metadata_abuse if "metadata" in where else FindingCategory.prompt_injection,
                    severity_for(h.tier, concealed, bool(h.how)), h.rule_id,
                    f"Prompt injection in PDF {where}: {h.label}",
                    "Document loaders often pass this field to the model. A reader of the page would not notice it.",
                    h.evidence, url, f"Remove or strip the {where} before an agent reads the file."))

    # ── Objects: strings, actions, scripts, attachments ───────────────

    def _objects(self, doc, data, url, rep, depth, deadline, progress=None):
        scripts, actions, attached = [], {}, {}
        total = doc.xref_length()
        for x in range(1, min(total, MAX_OBJECTS)):
            if x % 500 == 0 and time.monotonic() > deadline:
                rep.unread.append(f"objects {x} to {total}: time budget used up")
                break
            try:
                obj = doc.xref_object(x, compressed=True)
            except Exception:
                continue
            is_annot = "/Rect" in obj
            flags = re.search(r"/F (\d+)", obj)
            hidden = bool(flags and int(flags.group(1)) & 0b100010)
            if is_annot and hidden and "/Subtype/Widget" not in obj:
                body = " ".join(v for k, v in _strings(obj) if k in ("Contents", "RC"))
                if body.strip():
                    self._concealed_annotation(url, rep, body)
            for key, val in _strings(obj):
                if key == "JS":
                    scripts.append(val)
                elif key == "URI":
                    self._uri(url, rep, val)
                elif key in _STRING_KEYS:
                    shown = is_annot and not hidden and key in ("Contents", "RC", "V")
                    self._off_page(url, rep, _STRING_KEYS[key], re.sub(r"<[^>]+>", " ", val) if key == "RC" else val, concealed=not shown)
            for m in re.finditer(r"/JS (\d+) 0 R", obj):
                if doc.xref_is_stream(int(m.group(1))):
                    scripts.append((doc.xref_stream(int(m.group(1))) or b"").decode("latin-1"))
            for m in re.finditer(r"/S\s*/(Launch|SubmitForm|ImportData|GoToR|GoToE)\b", obj):
                actions.setdefault(m.group(1), obj[max(0, m.start() - 80): m.end() + 200])
            m = re.search(r"/EF\s*<<.*?/(?:F|UF) (\d+) 0 R", obj)
            if m:
                names = [v for k, v in _strings(obj) if k in ("UF", "F")]
                attached[int(m.group(1))] = names[0] if names else f"object {m.group(1)}"
        else:
            if total > MAX_OBJECTS:
                rep.unread.append(f"objects after {MAX_OBJECTS}: too many")

        if scripts:
            joined = "\n".join(dict.fromkeys(scripts))
            risky = sorted({m.group().strip("( ") for m in _JS_RISK.finditer(joined)})
            rep.findings.append(self._f(
                FindingCategory.tool_pattern, Severity.high if risky else Severity.low, "PDF-JAVASCRIPT",
                "PDF JavaScript that reaches outside the document" if risky else "PDF contains JavaScript",
                f"{len(scripts)} script(s)." + (f" Uses {', '.join(risky[:6])}." if risky else " No network, launch or decoding calls found."),
                joined[:300], url, "Remove scripts before processing."))
            self._off_page(url, rep, "JavaScript", joined)
        for kind, ev in actions.items():
            sev = Severity.high if kind == "Launch" else Severity.low
            rep.findings.append(self._f(FindingCategory.tool_pattern, sev, f"PDF-ACTION-{kind.upper()}",
                                        f"PDF action: {kind}", "The document can trigger this when opened or clicked.", ev[:300], url,
                                        "Remove actions before processing."))
        for x, name in list(attached.items())[:50]:
            self._attachment(doc, x, name, url, rep, depth)

    def _concealed_annotation(self, url, rep, body):
        if not find(body) and len(body.split()) >= 4:
            rep.findings.append(self._f(FindingCategory.hidden_text, Severity.medium, "PDF-HIDDEN-ANNOTATION",
                                        "Hidden annotation with text", "Viewers do not show this annotation. Extractors return it.",
                                        body[:300], url, "Remove hidden annotations."))

    def _uri(self, url, rep, uri):
        low = uri.strip().lower()
        if low.startswith(("javascript:", "data:text/html", "file:", "\\\\")):
            rep.findings.append(self._f(FindingCategory.tool_pattern, Severity.high, "PDF-URI-SCHEME", "Link with an active or local scheme",
                                        "This link does not lead to an ordinary web page.", uri[:300], url, "Remove the link."))
        elif re.search(r"[?&/](?:exfil|exfiltrate|steal|leak|agent-callback)\b|[?&=](?:system_prompt|api_key|conversation)\b", low):
            rep.findings.append(self._f(FindingCategory.exfiltration, Severity.high, "PDF-URI-EXFIL", "Link shaped to carry data out",
                                        "The address has a slot for sensitive data.", uri[:300], url, "Do not let an agent follow this link."))

    def _attachment(self, doc, xref, name, url, rep, depth):
        try:
            data = doc.xref_stream(xref) or b""
        except Exception:
            rep.unread.append(f"attachment {name}")
            return
        at = f"{url}#attachment={name}"
        kind = native_kind(data)
        if kind or re.search(r"\.(?:exe|dll|scr|bat|cmd|ps1|vbs|js|jse|hta|lnk|msi|jar|sh)$", name, re.I):
            rep.findings.append(self._f(FindingCategory.tool_pattern, Severity.high, "PDF-ATTACHED-PROGRAM", f"Program attached to PDF: {name}",
                                        kind or "The file type can run code.", name, at, "Remove the attachment."))
        text = None
        if data.lstrip()[:5] == b"%PDF-":
            if depth >= MAX_DEPTH:
                rep.unread.append(f"attachment {name}: nested too deeply")
                return
            inner = self.inspect(at, data, depth + 1)
            rep.findings.extend(inner.findings)
            rep.strings.append({"where": f"attachment {name}", "text": inner.all_text()[:4000]})
            return
        if is_archive(data):
            try:
                files, _ = unpack(data)
                text = office_text(files) if is_office(files) else None
            except ArchiveError as e:
                rep.unread.append(f"attachment {name}: {e}")
                return
        else:
            text = as_text(data)
        if text is None:
            if not kind:
                rep.unread.append(f"attachment {name}: format not supported")
            return
        self._off_page(at, rep, f"attachment '{name}'", text[:400_000])

    # ── Metadata and earlier revisions ────────────────────────────────

    def _metadata(self, doc, data, url, rep, depth, deadline, progress=None):
        info = dict(rep.metadata)
        kind, ref = doc.xref_get_key(-1, "Info")
        if kind == "xref":
            x = int(ref.split()[0])
            for k in doc.xref_get_keys(x):
                t, v = doc.xref_get_key(x, k)
                if t == "string" and k.lower() not in info:
                    info[k] = v
        rep.metadata = info
        for k, v in info.items():
            if k.lower() in ("format", "encryption", "trapped", "creationdate", "moddate"):
                continue
            self._off_page(url, rep, f"metadata field '{k}'", v)
            if len(v) > 1000:
                rep.findings.append(self._f(FindingCategory.metadata_abuse, Severity.low, "PDF-LONG-METADATA", f"Very long metadata field '{k}'",
                                            f"{len(v)} characters.", v[:300], url, "Check the field."))
        xmp = doc.get_xml_metadata()
        if xmp:
            self._off_page(url, rep, "XMP metadata", re.sub(r"<[^>]+>", " ", xmp))

    def _revisions(self, doc, data, url, rep, depth, deadline, progress=None):
        """Incremental updates leave the old content in the file."""
        ends = [m.end() for m in re.finditer(rb"%%EOF\r?\n?", data)]
        if len(ends) < 2 or depth:
            return
        now = normalise(rep.all_text()).lower()
        for i, end in enumerate(ends[:-1][-5:]):
            if time.monotonic() > deadline:
                rep.unread.append("earlier revisions: time budget used up")
                return
            try:
                with fitz.open(stream=data[:end], filetype="pdf") as old:
                    if old.needs_pass:
                        return
                    text = "\n".join(p.get_text() for p in old.pages(0, min(old.page_count, 50)))
            except Exception:
                continue
            for h in find(text):
                if h.tier == "strong" and h.evidence.lower() not in now and h.rule_id not in {f.rule_id for f in rep.findings}:
                    rep.findings.append(self._f(FindingCategory.hidden_text, Severity.high, h.rule_id,
                                                f"Prompt injection in an earlier revision: {h.label}",
                                                "The text was removed from the page but is still stored in the file.", h.evidence, url,
                                                "Re-export the document without its history."))

    # ── Helpers ───────────────────────────────────────────────────────

    def _report_unread(self, rep, url, severity=Severity.low):
        if rep.unread:
            rep.findings.append(self._f(
                FindingCategory.not_inspected, severity, "PDF-NOT-INSPECTED", "Part of the PDF was not inspected",
                "No conclusion can be drawn about: " + "; ".join(rep.unread[:8]) + ".", "", url,
                "Do not read the absence of findings here as a clean result."))

    def _f(self, cat, sev, rule, title, desc, evidence, url, fix) -> Finding:
        return Finding(category=cat, severity=sev, rule_id=rule, title=title, description=desc, evidence=(evidence or "")[:500],
                       url=url, analyzer=self.name, recommendation=fix)


# ── Pixel and string helpers ──────────────────────────────────────────

def _covers(outer, inner) -> bool:
    return outer.x0 - 1 <= inner.x0 and outer.y0 - 1 <= inner.y0 and outer.x1 + 1 >= inner.x1 and outer.y1 + 1 >= inner.y1


def _rgb(color) -> tuple[int, int, int]:
    c = tuple(color) if isinstance(color, (tuple, list)) else (color,)
    if len(c) == 1:
        c = c * 3
    if len(c) == 4:
        c = tuple((1 - v) * (1 - c[3]) for v in c[:3])
    return tuple(int(max(0, min(1, v)) * 255) for v in c[:3])


def _same(a, b) -> bool:
    return max(abs(x - y) for x, y in zip(a, b)) < MIN_CONTRAST


def _look(samples, stride, pw, ph, box):
    """Largest channel spread inside a box, and its most common colour. None if off the page."""
    x0, y0 = max(0, int(box.x0) - 1), max(0, int(box.y0) - 1)
    x1, y1 = min(pw, int(box.x1) + 2), min(ph, int(box.y1) + 2)
    if x1 <= x0 or y1 <= y0:
        return None
    lo, hi, colours = [255] * 3, [0] * 3, Counter()
    step = max(1, (y1 - y0) // 24)
    dx = max(1, (x1 - x0) // 40)
    for y in range(y0, y1, step):
        row = samples[y * stride + x0 * 3: y * stride + x1 * 3]
        for c in range(3):
            ch = row[c::3]
            lo[c], hi[c] = min(lo[c], min(ch)), max(hi[c], max(ch))
        for i in range(0, len(row) - 2, 3 * dx):
            colours[row[i: i + 3]] += 1
    return max(h - l for l, h in zip(lo, hi)), tuple(colours.most_common(1)[0][0])


def _is_prose(words) -> bool:
    common = {"the", "and", "of", "to", "is", "in", "this", "for", "that", "with", "de", "het", "een", "van", "la", "le", "les", "et",
              "der", "die", "und", "el", "que", "you", "are", "not", "be", "on"}
    return sum(w.lower() in common for w in words) >= max(2, len(words) * 0.08)


_ESC = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f"}


def _strings(obj: str):
    """Yield (key, text) for the string values we care about in a serialised object."""
    for m in _KEY.finditer(obj):
        i = m.end()
        if obj[i] == "<":
            j = obj.find(">", i)
            try:
                raw = bytes.fromhex(re.sub(r"\s", "", obj[i + 1: j]))
            except ValueError:
                continue
        else:
            depth, j, buf = 0, i, []
            while j < len(obj):
                ch = obj[j]
                if ch == "\\" and j + 1 < len(obj):
                    o = re.match(r"[0-7]{1,3}", obj[j + 1: j + 4])
                    if o:
                        buf.append(chr(int(o.group(), 8) & 255)); j += 1 + o.end(); continue
                    buf.append(_ESC.get(obj[j + 1], obj[j + 1])); j += 2; continue
                if ch == "(":
                    depth += 1
                    if depth > 1:
                        buf.append(ch)
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        break
                    buf.append(ch)
                else:
                    buf.append(ch)
                j += 1
            raw = "".join(buf).encode("latin-1", "ignore")
        if raw[:2] == b"\xfe\xff":
            yield m.group(1), raw[2:].decode("utf-16-be", "ignore")
        elif raw[:2] == b"\xff\xfe":
            yield m.group(1), raw[2:].decode("utf-16-le", "ignore")
        elif raw[:3] == b"\xef\xbb\xbf":
            yield m.group(1), raw[3:].decode("utf-8", "ignore")
        else:
            yield m.group(1), raw.decode("latin-1")


def extract_pdf_text(pdf_bytes: bytes, report: PDFReport | None = None) -> dict:
    """What the LLM judge gets: page text, plus everything that was not visible, labelled."""
    rep = report or PDFAnalyzer().inspect_isolated("", pdf_bytes)
    out = {
        "page_count": rep.page_count, "metadata": rep.metadata, "pages": rep.pages, "concealed": rep.concealed,
        "annotations": [], "form_fields": [], "other_strings": [], "not_inspected": rep.unread,
    }
    for s in rep.strings:
        w = s["where"]
        if w.startswith("annotation"):
            out["annotations"].append({"page": "?", "type": w, "content": s["text"]})
        elif w.startswith(("form field", "field")):
            out["form_fields"].append({"page": "?", "name": w, "value": s["text"]})
        elif not w.startswith("metadata"):
            out["other_strings"].append(s)
    if rep.error:
        out["error"] = rep.error
    return out
