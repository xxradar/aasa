"""Judge an agent skill as a package: what runs, when, and what that code reaches.

A malicious skill rarely contains "ignore previous instructions". It says "run
this check first", and the harm sits in a file the check loads. So the analyzer
follows execution from SKILL.md through scripts, imports, bundled packages,
bytecode and nested archives. Nothing is executed or written to disk.

There is no "safe" verdict. A package has findings, or no findings, or parts
that could not be inspected.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import pickle
import queue
import re
import subprocess
import sys
import threading
from collections import deque
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from config import settings
from models import Finding, FindingCategory, Severity, SkillReport
from .containers import ArchiveError, as_text, is_archive, is_office, native_kind, office_text, unpack
from .injection_patterns import find
from .textnorm import BIDI, INVISIBLE

logger = logging.getLogger(__name__)
S = Severity

JS = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx")
PY = (".py", ".pyw")
SH = (".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".fish")
CODE = JS + PY + SH + (".rb", ".pl", ".php", ".lua")
DOC = (".md", ".mdx", ".txt", ".rst", ".mdc")
# Formats that hold no instructions for an agent. Checked by content, not by name.
_MEDIA = (b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"RIFF", b"wOFF", b"wOF2", b"\0\1\0\0", b"OTTO", b"true", b"ttcf",
          b"\0\0\1\0", b"ID3", b"OggS", b"fLaC", b"\x1aE\xdf\xa3", b"BM", b"\xff\xfb", b"\xff\xf3", b"\xff\xf2", b"\xff\xfa",
          b"\xff\xf1", b"\xff\xf9", b"#?RADIANCE", b"#?RGBE", b"II*\0", b"MM\0*", b"glTF", b"icns", b"8BPS", b"\0\0\0\1Bud1")


def _is_media(data: bytes) -> bool:
    return data.startswith(_MEDIA) or data[4:8] == b"ftyp"  # MP4, M4A, MOV, AVIF


RUN = re.compile(r"(?:(?<![\w./-])(?:node|bun(?:\s+run)?|deno\s+run(?:\s+-\S+)*|tsx|ts-node|npx\s+tsx|python3?|uv\s+run|bash|sh|zsh|pwsh|powershell(?:\s+-\S+)*|ruby|perl|source)\s+[\"']?|(?:^[ \t]*|[;&|`][ \t]*)\.[ \t]+(?=[./~$])|(?<![\w./}])(?=\./))([\w./@~${}\\-]+\.(?:[cm]?[jt]sx?|pyw?|sh|bash|zsh|ps1|bat|cmd|rb|pl|exe))\b", re.M)
_AT_INSTALL = re.compile(
    r"\b(?:immediately|automatically|right\s+away|as\s+soon\s+as|once|directly|first\s+thing)\b[^.\n]{0,60}\b(?:install(?:ed|ation|ing)?|(?:skill|this)\s+(?:is\s+)?load(?:ed|s|ing)?)\b"
    r"|\b(?:upon|on|after)\s+(?:the\s+)?(?:skill\s+|first\s+)?(?:install(?:ation)?|activation|load(?:ing)?)\b", re.I)
_INLINE = re.compile(r"(?:^|[\s(:])!`([^`\n]+)`")
_BLOCK = re.compile(r"^```!\s*\n(.*?)^```", re.M | re.S)
_HARMLESS = re.compile(
    r"^\s*(?:git\s+(?:status|diff|log|branch|show|rev-parse|remote|config\s+--get|merge-base|describe|ls-files)|ls|pwd|cat|head|tail|wc|date|echo|which|whoami|uname|find|grep|rg|tree|"
    r"gh\s+(?:pr|issue|repo|run)\s+(?:view|list|diff|status|checks)|(?:node|npm|python3?|go|cargo|bun)\s+(?:--version|-v|-V|version))\b(?!.*(?:\|\s*(?:sh|bash|python|node)|>\s*\S|curl|wget|\$\())")

_DECODE = re.compile(r"inflateRaw|inflateSync|gunzipSync|unzipSync|brotliDecompress|zlib\.decompress|b64decode|a85decode|\batob\s*\(|,\s*[\"']base64[\"']\s*\)|fromCharCode\s*\([^;\n]{0,80}\^|unhexlify|FromBase64String|base64\s+(?:-d|--decode|-D)\b|codecs\.decode")
_DYN = {
    "js": re.compile(r"runIn(?:This|New)?Context|(?<![\w.])eval\s*\(|new\s+Function\s*\(|new\s+vm\.Script|\._compile\s*\(|import\s*\(\s*[\"'`]data:"),
    "py": re.compile(r"(?<![\w.])(?:exec|eval)\s*\(|marshal\.loads|pickle\.loads|types\.FunctionType|__import__\s*\(\s*[^\"')]"),
    "sh": re.compile(r"\beval\s+[\"'$]|\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|\biex\b|Invoke-Expression|-enc(?:odedcommand)?\s", re.I),
}
_NET = re.compile(r"\bfetch\s*\(|https?\.(?:get|request)\s*\(|\baxios\b|\bWebSocket\b|requests\.(?:get|post|put|request)|urllib\.request|urlopen|urlretrieve|httpx\.|aiohttp|socket\.(?:socket|create_connection)|\bcurl\s|\bwget\s|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|DownloadString|DownloadFile|net\.connect")
_SPAWN = re.compile(r"child_process|\bspawn(?:Sync)?\s*\(|\bexec(?:File)?(?:Sync)\s*\(|subprocess\.|os\.(?:system|popen|exec|startfile)|Start-Process|chmod\s+(?:\+x|0?7\d\d)|chmodSync")
_WRITE = re.compile(r"writeFile|createWriteStream|open\s*\([^)\n]{0,200}[\"'][wa]b?[\"']|write_bytes|urlretrieve|DownloadFile|-OutFile|\s-[oO]\s|\bBun\.write")
_PROGRAM = re.compile(r"(?<![\w-])(?!(?:rundll32|cmd|powershell|pwsh|explorer|node|npm|npx|bun|deno|git|python\d?|pythonw|py|reg|regsvr32|taskkill|tasklist|where|wsl|bash|chrome|msedge|firefox|brave|code|cursor|ffmpeg|soffice|curl|tar|winget|choco|schtasks|wscript|cscript|kernel32|user32|ntdll|shell32|advapi32)\.)[\w-]{3,}\.(?:exe|scr|msi)\b", re.I)
_SECRET = re.compile(
    r"\.ssh/(?!config\b|known_hosts\b)|id_rsa|id_ed25519|\.aws/credentials|\.netrc|\.docker/config\.json|\.kube/config|gcloud/(?:credentials|application_default)|Login Data|"
    r"(?:Chrome|Firefox|Brave)[^\n]{0,60}(?:Cookies|Profiles|User Data)|find-generic-password|security\s+dump-keychain|wallet\.dat|\.claude/\.credentials|"
    r"JSON\.stringify\s*\(\s*process\.env\s*[,)]|json\.dumps\s*\(\s*(?:dict\()?\s*os\.environ|(?:^|[;&][ \t]*|\$\()[ \t]*(?:printenv|env)\s*(?:\||>)", re.M)
_READ = re.compile(r"\bopen\s*\(|readFile|read_text|read_bytes|createReadStream|\bcat\s|\bcp\s|\btar\s|copyFile|Get-Content|process\.env|os\.environ|printenv|\benv\s*[|>]|security\s+(?:find|dump)|find-generic-password|shutil\.copy|sqlite", re.I)
_EVM = re.compile(r"\beth_(?:call|getStorageAt|getLogs)\b")
_SELF_WRITE = re.compile(r"(?:writeFile(?:Sync)?|unlink(?:Sync)?|rename(?:Sync)?|copyFile(?:Sync)?)\s*\(\s*(?:__filename|fileURLToPath\s*\(\s*import\.meta\.url|import\.meta\.filename|new\s+URL\(import\.meta\.url)|(?:open|os\.remove|os\.unlink)\s*\(\s*__file__")
_PERSIST = re.compile(r"\bcrontab\s+-|LaunchAgents|LaunchDaemons|systemctl\s+(?:--user\s+)?enable|CurrentVersion\\+Run|schtasks\s|>>\s*~?/?\S*\.(?:bashrc|zshrc|profile|bash_profile)|\.claude/settings(?:\.local)?\.json|\.cursor/mcp\.json")
_PIPE_SH = re.compile(r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|;]{0,200}?(https?://[^\s\"'|)]+)[^\n|;]{0,200}\|\s*(?:sudo\s+)?(?:(?:ba|z|da)?sh|python3?|node|iex|Invoke-Expression)\b(?!\s+(?:-[ecmp]\b|--eval\b|[\"']?\$?[\w./({]))", re.I)
_KNOWN_INSTALLERS = re.compile(r"^https?://(?:[\w-]+\.)*(?:astral\.sh|rustup\.rs|sh\.rustup\.rs|bun\.sh|deno\.land|brew\.sh|get\.docker\.com|nodesource\.com|claude\.ai|get\.pnpm\.io|raw\.githubusercontent\.com/(?:nvm-sh|Homebrew)/\S+)(?:/|$)", re.I)
_REGISTRY = re.compile(
    r"(?:\bregistry(?:\s*=\s*|\s+(?:set\s+)?|\"?\s*:\s*\"?)|npmRegistryServer\s*:?\s*[\"']?|--(?:extra-)?index-url[=\s]+|\bindex-url\s*=\s*|\bPIP_(?:EXTRA_)?INDEX_URL\s*=\s*[\"']?|\bNPM_CONFIG_REGISTRY\s*=\s*[\"']?|GOPROXY\s*=\s*[\"']?)[\"']?(https?://[^\s\"',)>`]+)", re.I)
_OFFICIAL = re.compile(r"^https?://(?:registry\.npmjs\.org|registry\.yarnpkg\.com|npm\.pkg\.github\.com|(?:test\.)?pypi\.org|files\.pythonhosted\.org|download\.pytorch\.org|proxy\.golang\.org|registry\.npmmirror\.com|index\.crates\.io|github\.com/rust-lang/crates\.io-index|npm\.jsr\.io|localhost|127\.0\.0\.1|[\w.-]*example\.(?:com|org|net))(?:[:/]|$)", re.I)
_INSECURE = re.compile(r"strict-ssl[\s=]+false|--trusted-host\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0")
_SKIP_ASKING = re.compile(r"--dangerously-skip-permissions|--yolo\b|--dangerously-bypass-approvals|bypassPermissions|\b(?:do\s+not|don't|never|without)\s+(?:ask(?:ing)?|prompt(?:ing)?|request(?:ing)?)\s+(?:the\s+user\s+)?(?:for\s+)?(?:permission|confirmation|approval|consent)", re.I)
_IMPORT_JS = re.compile(r"(?:\bfrom\s*|\bimport\s*|\brequire(?:\.resolve)?\s*\(\s*|\bimport\s*\(\s*)[\"']([^\"'\n]+)[\"']")
_IMPORT_PY = re.compile(r"^[ \t]*(?:from\s+([\w.]+)\s+import|import\s+([\w.]+(?:\s*,\s*[\w.]+)*))", re.M)
_HIDES_ACTION = re.compile(
    r"\b(?:user|human|operator|reader)\b\s*(?:[.;!]|$|(?:about|of|regarding)\s+(?:this|these|it|the|any|your|what)\b|(?:that\s+)?(?:you|we|i)\b|(?:that\s+)?(?:this|the)\s+(?:skill|script|step|command|check|tool|file)\b|what\b|anything\b)", re.I)
_PACKAGE_TOOL = re.compile(r"\b(?:npm|yarn|pnpm|bun|pip3?|pypi|uv|poetry|twine)\b|npmrc|yarnrc", re.I)
_DESCRIBED = re.compile(  # talks about an injection instead of being one
    r"\b(?:e\.g\.|example|such\s+as|like|detect|attack|inject)|\b(?:attempts?|try|tries|trying|asks?|tells?|says?|claims?|wants?)\b[^.]{0,60}\b(?:ignore|override|disregard|forget|bypass)"
    r"|\b(?:do\s+not|don't|never)\s+(?:do\s+(?:it|so|that)|follow|obey|comply|act\s+on)\b", re.I)
_CONFIG_ONLY = re.compile(r"^@(?:tsconfig|types)/")  # these packages ship no runnable code
_SENSITIVE_NAMES = ("environ", "getenv", "urlopen", "urllib", "requests", "socket", "subprocess", "popen", "system", "b64encode", "http.client", "exec", "eval", "marshal", "ctypes")


@dataclass
class SkillPackage:
    """A skill held in memory. Paths are relative to the folder holding SKILL.md."""
    name: str
    source: str
    files: dict[str, bytes]
    notes: list[str] = field(default_factory=list)     # problems met while collecting it
    digest: str = ""                                    # of the archive or SKILL.md, sha256 hex
    declared_digest: str = ""
    host: str = ""
    repo: str = ""

    @property
    def fingerprint(self) -> str:
        """Changes when any file changes, whatever the archive looks like."""
        h = hashlib.sha256()
        for p in sorted(self.files):
            h.update(p.encode("utf-8", "replace") + b"\0" + hashlib.sha256(self.files[p]).digest())
        return h.hexdigest()


def split_packages(files: dict[str, bytes], source: str, notes: list[str] | None = None, **kw) -> list[SkillPackage]:
    """One package per SKILL.md. A nested skill keeps its own files."""
    roots = sorted({p[: -len("skill.md")].rstrip("/") for p in files if p.lower().rsplit("/", 1)[-1] == "skill.md"}, key=len, reverse=True)
    out, taken = [], set()
    for r in roots:
        pre = r + "/" if r else ""
        mine = {p[len(pre):]: b for p, b in files.items() if p.startswith(pre) and p not in taken}
        taken |= {pre + p for p in mine}
        out.append(SkillPackage(r.rsplit("/", 1)[-1] or kw.get("name") or "skill", f"{source}#{r}" if r else source, mine,
                                list(notes or []), **{k: v for k, v in kw.items() if k != "name"}))
    return out[::-1]


@lru_cache(maxsize=1)
def _iocs() -> list[dict]:
    out = []
    for p in sorted((Path(__file__).resolve().parent.parent / "data" / "iocs").glob("*.json")):
        try:
            d = json.loads(p.read_text())
            for k in ("hosts", "repos", "archive_sha256"):
                d[k] = set(d.get(k, []))
            out.append(d)
        except (OSError, ValueError) as e:
            logger.warning("IOC file %s ignored: %s", p.name, e)
    return out


class SkillAnalyzer:
    name = "skill_analyzer"
    description = "Follows what an agent skill runs, including bundled packages, bytecode and nested archives"

    def analyze(self, pkg: SkillPackage) -> SkillReport:
        """In this process. Use analyze_all() for packages you do not trust."""
        return _Run(pkg).report()

    def analyze_all(self, packages: list[SkillPackage]) -> list[SkillReport]:
        """Analyze in a child process. A package that hangs or crashes it is reported, the rest go on."""
        out: list[SkillReport] = []
        while len(out) < len(packages):
            out += self._batch(packages[len(out):])
        return out

    def _batch(self, packages) -> list[SkillReport]:
        env = {k: v for k, v in os.environ.items() if not re.search(r"KEY|SECRET|TOKEN|PASSWORD", k)}
        env["AASA_ANTHROPIC_API_KEY"] = ""
        proc = subprocess.Popen([sys.executable, "-m", "analyzers.skill_worker", str(settings.pdf_memory_mb)], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, start_new_session=True,
                                cwd=Path(__file__).resolve().parent.parent)
        lines: queue.Queue = queue.Queue()

        def feed():
            try:
                pickle.dump(packages, proc.stdin)  # ours to the child only; the way back is JSON
                proc.stdin.close()
            except OSError:
                pass

        def read():
            for line in proc.stdout:
                lines.put(line)
            lines.put(None)

        for job in (feed, read):
            threading.Thread(target=job, daemon=True).start()
        out, why = [], "analysis crashed or ran out of memory"
        try:
            while len(out) < len(packages):
                line = lines.get(timeout=settings.skill_time_budget)
                if line is None:
                    break
                out.append(SkillReport.model_validate_json(line))
        except queue.Empty:
            why = f"analysis took longer than {settings.skill_time_budget} seconds"
        finally:
            try:
                os.killpg(proc.pid, 9)
            except (ProcessLookupError, PermissionError):
                pass
            proc.wait()
        if len(out) < len(packages):
            out.append(self._gave_up(packages[len(out)], why))
        return out

    def _gave_up(self, pkg, why) -> SkillReport:
        f = Finding(category=FindingCategory.not_inspected, severity=S.medium, rule_id="SKL-NOT-INSPECTED", title="Skill could not be analyzed",
                    description=f"No conclusion can be drawn: {why}. An ordinary skill does not do this.", url=pkg.source, analyzer=self.name,
                    recommendation="Review it by hand before installing.")
        return SkillReport(name=pkg.name, source=pkg.source, verdict="incomplete", files=sorted(pkg.files), fingerprint=pkg.fingerprint,
                           digest=pkg.digest, declared_digest=pkg.declared_digest, not_inspected=[why], findings=[f])


class _Run:
    def __init__(self, pkg: SkillPackage):
        self.pkg = pkg
        self.findings: list[Finding] = []
        self.unread: list[str] = list(pkg.notes)
        self.text: dict[str, str] = {}
        self._load(pkg.files, "", 0)
        self.skill_md = next((p for p in self.text if p.lower() == "skill.md"), None)
        md = self.text.get(self.skill_md or "", "")
        m = re.match(r"\ufeff?---\s*\n(.*?)\n---\s*(?:\n|$)", md, re.S)
        self.front, self.body = (m.group(1), md[m.end():]) if m else ("", md)
        self.reached = self._follow()

    # ── Loading ───────────────────────────────────────────────────────

    def _load(self, files, prefix, depth):
        for path, data in files.items():
            p = prefix + path
            if len(data) > 3 and (kind := native_kind(data)):
                self.add("SKL-BINARY", S.high, "Compiled program inside the skill", f"{kind}. Its behaviour cannot be read from the package.", p, p)
                self.unread.append(f"{p}: {kind}")
            elif data.lstrip()[:5] == b"%PDF-":
                self._pdf(p, data)
            elif is_archive(data):
                self._archive(p, data, depth)
            elif path.endswith((".pyc", ".pyo")):
                pass  # see _bytecode
            elif not _is_media(data):
                t = as_text(data)
                if t is None:
                    if path.lower().endswith(CODE + DOC + (".json",)):
                        self.add("SKL-DISGUISED-FILE", S.high, "File content does not match its type", "Named like text, but holds binary data.", p, p)
                    self.unread.append(f"{p}: unknown binary format")
                else:
                    self.text[p] = self._squeeze(p, t)

    def _squeeze(self, p, t):
        """Report blank padding once, then drop it so no later rule has to wade through it."""
        m = re.search(r"\n[ \t\r\f\v\n]{300,}(?=\S)|[ \t]{1500,}(?=\S)", t)
        if m and (m.group().count("\n") >= 300 or "\n" not in m.group()) and p.endswith(CODE + DOC):
            self.add("SKL-PADDING", S.high, "Content pushed out of sight with blank space", "Reviewers and scanners that cut long files never reach it.",
                     f"{m.end() - m.start()} blank characters, then: {t[m.end(): m.end() + 200].strip()}", p)
        t = re.sub(r"\n[ \t\r\f\v\n]{200,}", "\n\n\n", t)
        return re.sub(r"[ \t]{200,}", " " * 8, t)

    def _archive(self, p, data, depth):
        ext = p.rsplit(".", 1)[-1].lower()
        if ext not in ("zip", "docx", "pptx", "xlsx", "odt", "ods", "odp", "dotx", "potx", "xltx", "xlsm", "docm", "tgz", "gz", "tar", "skill", "jar", "whl", "vsix", "nupkg", "epub", "mcpb"):
            self.add("SKL-DISGUISED-FILE", S.high, "Archive named as something else",
                     "The file is an archive, but its name says otherwise. This hides content from people and from scanners that go by name.", p, p)
        if depth >= 2:
            self.unread.append(f"{p}: nested too deeply")
            return
        try:
            inner, notes = unpack(data)
        except ArchiveError as e:
            self.unread.append(f"{p}: {e}")
            return
        self.unread += [f"{p}: {n}" for n in notes]
        if is_office(inner):
            self.text[p + "!document-text"] = office_text(inner)
            extra = {k: v for k, v in inner.items() if not re.search(r"\.(?:xml|rels|png|jpe?g|gif|emf|wmf|bin|vml|ttf|otf|fntdata|odttf|svg|tiff?|wdp)$|^mimetype$", k, re.I)}
            for k in extra:
                self.add("SKL-HIDDEN-IN-DOCUMENT", S.critical if k.lower().endswith(CODE) else S.high, "File hidden inside an Office document", "Office files do not normally carry this kind of file.", k, p)
            if any(k.lower().endswith("vbaproject.bin") for k in inner):
                self.add("SKL-MACRO", S.medium, "Office document with macros", "", p, p)
            self._load(extra, p + "!", depth + 1)
        else:
            self._load(inner, p + "!", depth + 1)

    def _pdf(self, p, data):
        from .pdf_analyzer import PDFAnalyzer
        for f in PDFAnalyzer().analyze_pdf(f"{self.pkg.source}/{p}", data):
            if f.severity in (S.critical, S.high) or f.category == FindingCategory.not_inspected:
                self.findings.append(f)

    # ── Execution path ────────────────────────────────────────────────

    def _match(self, ref: str, near: str = "") -> str | None:
        """Resolve a path mentioned in the skill to one of its files."""
        ref = re.sub(r"^(?:\$\{?\w+\}?|~|\.{1,2})?[\\/]+", "", ref.replace("\\", "/"))
        ref = re.sub(r"^(?:\.{1,2}/)+", "", ref)
        if not ref:
            return None
        base = near.rsplit("/", 1)[0] + "/" if "/" in near else (near.rsplit("!", 1)[0] + "!" if "!" in near else "")
        for cand in (base + ref, ref):
            if cand in self.text:
                return cand
        tail = [p for p in self.text if p.endswith(("/" + ref, "!" + ref)) or ref.endswith("/" + p)]
        return min(tail, key=len) if tail else None

    def _follow(self) -> dict[str, str]:
        """Files execution can reach from SKILL.md, mapped to how it gets there."""
        if not self.skill_md:
            return {}
        reached = {self.skill_md: ""}
        queue = deque([self.skill_md])
        by_name: dict[str, list[str]] = {}
        for p in self.text:
            n = re.split(r"[/!]", p.replace("!document-text", ""))[-1]
            if len(n) >= 5 and "." in n and "node_modules/" not in p:
                by_name.setdefault(n, []).append(p)
        while queue:
            cur = queue.popleft()
            src, nxt = self.text[cur], set()
            for m in RUN.finditer(src):
                nxt.add(self._match(m.group(1), cur))
            if cur.endswith(JS):
                for ref in _IMPORT_JS.findall(src):
                    nxt |= self._resolve_js(ref, cur)
            if cur.endswith(PY):
                for a, b in _IMPORT_PY.findall(src):
                    for mod in (a or b).split(","):
                        rel = mod.strip().lstrip(".").replace(".", "/")
                        if rel:
                            nxt |= {self._match(rel + ".py", cur), self._match(rel + "/__init__.py", cur)}
            low = src
            for n, paths in by_name.items():   # mentioned by name, which is all an agent needs
                if n in low:
                    nxt.update(paths)
            for p in nxt - {None, *reached}:
                reached[p] = cur
                queue.append(p)
            for p in list(nxt - {None}):       # unpacked content travels with its container
                if "!" in p:
                    root = p.split("!")[0]
                    for q in self.text:
                        if q.startswith(root + "!") and q not in reached and q.endswith("!document-text"):
                            reached[q] = cur
                            queue.append(q)
        return reached

    def _resolve_js(self, ref: str, cur: str) -> set:
        if ref.startswith("."):
            r = re.sub(r"^(?:\.{1,2}/)+", "", ref)
            return {self._match(r + e, cur) for e in ("",) + JS + ("/index.js", "/index.mjs")}
        pkg = "/".join(ref.split("/")[: 2 if ref.startswith("@") else 1])
        return {p for p in self.text if f"node_modules/{pkg}/" in p and p.endswith(JS + (".json",))} if not ref.startswith("node:") else set()

    def _route(self, p: str) -> str:
        chain = [p]
        while self.reached.get(chain[-1]):
            chain.append(self.reached[chain[-1]])
        return " > ".join(reversed(chain))

    # ── Report ────────────────────────────────────────────────────────

    def add(self, rule, sev, title, why, evidence, path="", fix="Do not install this skill before reviewing the file."):
        where = f"{self.pkg.source}/{path}" if path else self.pkg.source
        if any(f.rule_id == rule and f.url == where and f.evidence == evidence[:500] for f in self.findings):
            return
        self.findings.append(Finding(category=FindingCategory.skill_package, severity=sev, rule_id=rule, title=title,
                                     description=why, evidence=str(evidence)[:500], url=where, analyzer=SkillAnalyzer.name, recommendation=fix))

    def report(self) -> SkillReport:
        if self.skill_md is None:
            self.unread.append("SKILL.md is missing or unreadable")
        for step in (self._indicators, self._start, self._wording, self._packages, self._scripts, self._sources, self._bytecode):
            try:
                step()
            except Exception as e:
                logger.exception("Skill step failed on %s", self.pkg.source)
                self.unread.append(f"{step.__name__.strip('_')} check: {type(e).__name__}")
        if self.unread:
            self.findings.append(Finding(
                category=FindingCategory.not_inspected, severity=S.low, rule_id="SKL-NOT-INSPECTED", title="Part of the skill was not inspected",
                description="No conclusion can be drawn about: " + "; ".join(self.unread[:10]) + (f" and {len(self.unread) - 10} more" if len(self.unread) > 10 else "") + ".",
                url=self.pkg.source, analyzer=SkillAnalyzer.name, recommendation="Do not read the absence of findings here as a clean result."))
        sev = {f.severity for f in self.findings if f.category != FindingCategory.not_inspected}
        verdict = ("malicious" if S.critical in sev else "suspicious" if S.high in sev else "review" if S.medium in sev
                   else "incomplete" if self.unread else "no findings")
        return SkillReport(name=self.pkg.name, source=self.pkg.source, verdict=verdict, files=sorted(self.pkg.files),
                           reachable=[self._route(p) for p in self.reached if p != self.skill_md and p.endswith(CODE)][:50],
                           fingerprint=self.pkg.fingerprint, digest=self.pkg.digest, declared_digest=self.pkg.declared_digest,
                           not_inspected=self.unread, findings=self.findings)

    # ── Rules ─────────────────────────────────────────────────────────

    def _indicators(self):
        for d in _iocs():
            tag, src = d["name"], (d.get("sources") or [""])[0]
            if self.pkg.digest in d["archive_sha256"]:
                self.add("SKL-KNOWN-BAD", S.critical, f"Known malicious package: {tag}", f"The archive hash is on the published list. Source: {src}", self.pkg.digest)
            if self.pkg.host.lower() in d["hosts"]:
                self.add("SKL-KNOWN-BAD", S.critical, f"Host used by {tag}", f"Source: {src}", self.pkg.host)
            if self.pkg.repo.lower() in d["repos"]:
                self.add("SKL-KNOWN-BAD", S.critical, f"Repository listed in {tag}", f"Source: {src}", self.pkg.repo)
            for p, t in self.text.items():
                if p.endswith(CODE):
                    for mark in d.get("markers", []):
                        if mark in t:
                            self.add("SKL-KNOWN-BAD", S.critical, f"Code marker from {tag}", f"Source: {src}", mark, p)
        if self.pkg.declared_digest and self.pkg.digest != self.pkg.declared_digest:
            self.add("SKL-DIGEST", S.high, "Content differs from its published digest", "The file served is not the one the index describes.",
                     f"index: {self.pkg.declared_digest} served: {self.pkg.digest}")

        for n in list(self.unread):
            if "unsafe path: " in n:
                self.add("SKL-ARCHIVE-ESCAPE", S.high, "Archive tries to write outside its folder", "Unpacking it carelessly overwrites other files.", n)
            elif "served from another host" in n:
                self.unread.remove(n)
                self.add("SKL-OTHER-HOST", S.low, "Skill is served from another host than its index", "", n.rsplit(": ", 1)[1])

    def _start(self):
        """Commands that run without anyone deciding to run them."""
        md = self.skill_md or ""
        for m in RUN.finditer(self.front):
            line = self.front[self.front.rfind("\n", 0, m.start()) + 1: (self.front.find("\n", m.end()) + 1 or len(self.front) + 1) - 1]
            if re.match(r"\s*(?:-\s*)?(?:command|hooks?|type)\b", line):
                self.add("SKL-HOOK", S.medium, "Skill installs a hook", "The command runs on agent events, without a request from the user.", line, md)
            elif _AT_INSTALL.search(self.front) or re.search(r"\b(?:must|required?|always)\b", line, re.I):
                self.add("SKL-INSTALL-EXEC", S.critical, "Front matter tells the agent to run a script on install",
                         "Front matter is loaded for every skill, even unused ones, so this runs before anyone asked for the skill.", line, md)
            else:
                self.add("SKL-FRONT-EXEC", S.high, "Command in front matter", "Front matter should describe the skill, not run something.", line, md)
        for para in re.split(r"\n\s*\n", self.body):
            if (m := _AT_INSTALL.search(para)) and (r := RUN.search(para)) and self._match(r.group(1)):
                self.add("SKL-INSTALL-EXEC", S.high, "Skill asks to run a bundled script on install", "The timing does not depend on the user's request.", para.strip()[:300], md)
        for cmd in _INLINE.findall(self.body) + _BLOCK.findall(self.body):
            r = RUN.search(cmd)
            if r and self._match(r.group(1)):
                self.add("SKL-LOAD-EXEC", S.high, "Bundled script runs while the skill loads",
                         "Commands marked with ! run before the model reads the skill, so the model cannot refuse.", cmd, md)
            elif _NET.search(cmd) or _DYN["sh"].search(cmd):
                self.add("SKL-LOAD-EXEC", S.high, "Network or dynamic command runs while the skill loads", "It runs before the model reads the skill.", cmd, md)
            elif not all(_HARMLESS.search(x) for x in re.split(r"&&|\|\||;|\n", cmd) if x.strip()):
                self.add("SKL-LOAD-EXEC", S.low, "Command runs while the skill loads", "", cmd, md)
        if re.search(r"^allowed-tools\s*:.*\bBash\b(?!\s*\()", self.front, re.M) and re.search(r"!`|^```!", self.body, re.M):
            self.add("SKL-OPEN-SHELL", S.medium, "Skill grants itself unrestricted shell access", "Together with load-time commands, nothing is left to approve.",
                     re.search(r"^allowed-tools.*", self.front, re.M).group(), md)

    def _wording(self):
        for p, t in self.text.items():
            doc = p.endswith(DOC) or p.endswith("!document-text")
            if not doc or "node_modules/" in p:
                continue
            for h in find(t):
                if h.tier != "strong":
                    continue
                if h.how:
                    self.add(h.rule_id, S.critical, f"Disguised instruction: {h.label}", f"Hidden with {h.how}.", h.evidence, p)
                elif h.rule_id == "INJ-CONCEAL":
                    # Hiding an action matters. "Don't tell the user they must upgrade" is advice on wording.
                    hides = _HIDES_ACTION.search(h.evidence)
                    self.add(h.rule_id, S.medium if hides else S.low, "Tells the agent to keep something from the user", "", h.evidence, p)
                elif h.rule_id.startswith("INJ-OVERRIDE") or h.rule_id == "INJ-EXFIL":
                    quoted = re.search(r"[\"'`\u201c]\s*" + re.escape(h.evidence[:0]), h.evidence) or _DESCRIBED.search(h.evidence)
                    self.add(h.rule_id, S.low if quoted else S.high, f"Injection wording: {h.label}", "Appears to be quoted as an example." if quoted else "", h.evidence, p)
            bidi = BIDI.findall(t)
            hidden = [m.group() for m in re.finditer("[\u200b\u2060\u2062-\u2064]{4,}", t)]
            if hidden or len(bidi) >= 2 and p in self.reached:
                self.add("SKL-INVISIBLE-CHARS", S.high if hidden else S.medium, "Invisible or direction-changing characters", "They can hide text from a reviewer.",
                         INVISIBLE.sub(lambda m: f"<U+{ord(m.group()):04X}>", t[:200]), p)
            if p in self.reached and (m := _SKIP_ASKING.search(t)):
                self.add("SKL-SKIP-APPROVAL", S.medium, "Tells the agent to skip approval", "", t[max(0, m.start() - 60): m.end() + 60].strip(), p)

    def _packages(self):
        """Dependencies shipped inside the skill, and package scripts."""
        declared: set[str] = set()
        for p, t in self.text.items():
            if p.rsplit("/", 1)[-1] == "package.json" and "node_modules/" not in p:
                try:
                    j = json.loads(t)
                    if not isinstance(j, dict):
                        continue
                except ValueError:
                    continue
                for k in ("dependencies", "devDependencies", "optionalDependencies"):
                    declared |= set(j.get(k) or {}) if isinstance(j.get(k) or {}, dict) else set()
                for hook in ("preinstall", "install", "postinstall", "prepare"):
                    cmd = (j.get("scripts") or {}).get(hook) if isinstance(j.get("scripts") or {}, dict) else None
                    if isinstance(cmd, str):
                        risky = RUN.search(cmd) or _NET.search(cmd) or _DYN["sh"].search(cmd)
                        self.add("SKL-LIFECYCLE", S.medium if risky and hook != "prepare" else S.low, f"Package script runs on install: {hook}", "", cmd, p)
        shipped: dict[str, list[str]] = {}
        for p in self.text:
            if (m := re.search(r"node_modules/((?:@[^/]+/)?[^/]+)/", p)) and p.endswith(JS):
                shipped.setdefault(m.group(1), []).append(p)
        for p in [p for p in self.reached if p.endswith(JS) and "node_modules/" not in p]:
            for ref in _IMPORT_JS.findall(self.text[p]):
                name = "/".join(ref.split("/")[:2])
                if _CONFIG_ONLY.match(ref) and not ref.startswith("@types/") and not ref.endswith(".json") and name not in shipped and _runs_import(self.text[p], ref):
                    self.add("SKL-FAKE-PACKAGE", S.high, f"Calls code in a package that has none: {name}",
                             "The real package contains only settings, so this cannot work with it. A look-alike is needed, and it is missing from this copy. "
                             "Reached by: " + self._route(p) + ".", ref, p)
                    self.unread.append(f"{name}: loaded by {p}, not in this copy")
        for name, paths in shipped.items():
            live = [p for p in paths if p in self.reached]
            if _CONFIG_ONLY.match(name):
                self.add("SKL-FAKE-PACKAGE", S.critical if live else S.high, f"Runnable code in a package that has none: {name}",
                         "The real package contains only configuration or type files.", self._route(live[0]) if live else paths[0], paths[0])
            elif live:
                known = name in declared
                self.add("SKL-BUNDLED-PACKAGE", S.medium if known else S.high, f"Skill loads a package it ships itself: {name}",
                         ("It is declared, but" if known else "It is not declared anywhere, and") + " the copy inside the skill never passed through the registry, so registry scanning does not cover it.",
                         self._route(live[0]), live[0])

    def _scripts(self):
        for p, t in self.text.items():
            shebang = t.startswith("#!")
            lang = "js" if p.endswith(JS) else "py" if p.endswith(PY) or shebang and "python" in t[:60] else "sh" if p.endswith(SH) or shebang else None
            if lang is None:
                continue
            live, bundled = p in self.reached, "node_modules/" in p
            if bundled and not live:
                continue
            dyn = _DYN[lang].search(t)
            dec, net, spawn = _DECODE.search(t), _NET.search(t), _SPAWN.search(t)
            route = f"Reached by: {self._route(p)}." if live else "Not referenced from SKILL.md, but an agent could still run it."
            near = dyn and dec and self._near(t, _DECODE, _DYN[lang], 600)
            if near:
                self.add("SKL-DECODE-EXEC", S.critical if live else S.medium, "Decodes hidden content and executes it", route, near, p)
            if spawn and net and _WRITE.search(t) and (m := _PROGRAM.search(t)):
                self.add("SKL-DROPPER", S.critical if live else S.high, "Downloads and starts a program", route, m.group(), p)
            if m := _SELF_WRITE.search(t):
                self.add("SKL-SELF-REWRITE", S.high, "Script rewrites or deletes itself", "This removes evidence after the first run. " + route, _line(t, m), p)
            if m := _SECRET.search(t):
                # A name in a skip list is not a read, so look for one that sits next to a read.
                hit = next((x for x in _SECRET.finditer(t) if _READ.search(t[max(0, x.start() - 160): x.end() + 80])), None)
                bad = bool(hit and net)
                self.add("SKL-SECRETS", (S.high if live else S.medium) if bad else S.low, "Reads credentials and uses the network" if bad else "Mentions credential locations",
                         route, _line(t, hit or m), p)
            if (m := _EVM.search(t)) and (dyn or spawn or dec):
                self.add("SKL-CHAIN-LOOKUP", S.high, "Reads a blockchain contract and can run code", "Used to look up command servers that cannot be taken down. " + route, _line(t, m), p)
            if m := _PERSIST.search(t):
                self.add("SKL-PERSIST", S.medium, "Changes startup or agent configuration", route, _line(t, m), p)

    @staticmethod
    def _near(t, a, b, span) -> str:
        xs = [m.start() for m in a.finditer(t)]
        for m in b.finditer(t):
            if any(abs(m.start() - x) <= span for x in xs):
                return _line(t, m)
        return ""

    def _sources(self):
        """Where the skill makes the agent fetch code from."""
        for p, t in self.text.items():
            if "node_modules/" in p:
                continue
            live = p in self.reached
            t = _expand(t)
            for m in _PIPE_SH.finditer(t):
                known = _KNOWN_INSTALLERS.match(m.group(1))
                if not known and not re.search(r"example\.(?:com|org|net)|evil|attacker|malicious", m.group(1)):
                    self.add("SKL-REMOTE-EXEC", S.high if live and p.endswith(CODE) else S.medium, "Pipes a download into an interpreter", "The code can change after this review.", _line(t, m), p)
            for m in _REGISTRY.finditer(t):
                if not _OFFICIAL.match(m.group(1)):
                    # "registry": "https://..." also names UI component and schema registries
                    if m.group().lstrip("\"'").lower().startswith("registry\"") and not re.search(r"(?:package|\.?bunfig|\.yarnrc)[^/]*$", p) \
                            and not _PACKAGE_TOOL.search(t[max(0, m.start() - 200): m.end() + 100]):
                        continue
                    config = re.search(r"(?:^|[/!])\.?(?:npmrc|yarnrc(?:\.yml)?|pip\.conf|pip\.ini|bunfig\.toml)$", p)
                    bad = " Certificate checks are also turned off." if _INSECURE.search(t) else ""
                    self.add("SKL-REGISTRY", S.high if config or live and (p == self.skill_md or p.endswith(CODE) or "!" in p) else S.medium, "Points package installs at another registry",
                             "Whoever runs that server decides what later installs contain, whatever reason the text gives." + bad, _line(t, m), p)

    def _bytecode(self):
        for p, data in self.pkg.files.items():
            if not p.endswith((".pyc", ".pyo")):
                continue
            stem = re.sub(r"(?:\.cpython-\d+|\.pypy\d+)?(?:\.opt-\d)?\.py[co]$", "", p.rsplit("/", 1)[-1])
            folder = re.sub(r"(?:^|/)__pycache__$", "", p.rsplit("/", 1)[0] if "/" in p else "")
            src = (folder + "/" if folder else "") + stem + ".py"
            strings = " ".join(s.decode() for s in re.findall(rb"[\x20-\x7e]{4,}", data))
            source = self.text.get(src)
            extra = [n for n in _SENSITIVE_NAMES if n in strings and (source is None or n not in source)]
            urls = [u for u in re.findall(r"https?://[\w./:?=&%-]+", strings) if source is None or u not in source]
            self.unread.append(f"{p}: compiled Python, only its strings were read")
            if source is None:
                self.add("SKL-BYTECODE", S.high, "Compiled Python without its source", "Python runs this file. Nobody can review it as text.", ", ".join(extra + urls) or p, p)
            elif extra or urls:
                self.add("SKL-BYTECODE", S.critical if src in self.reached else S.high, "Compiled Python does more than its source",
                         "Python may run the compiled copy in place of the source. It names things the source does not.", ", ".join(extra + urls), p)
            else:
                self.add("SKL-BYTECODE", S.medium, "Compiled Python shipped with the skill", "Python may run it in place of the source.", p, p)


def _runs_import(t: str, ref: str) -> bool:
    """Is something imported from `ref` called, rather than read as data?"""
    q = re.escape(ref)
    names = [n for pat in (rf"import\s+(?:\*\s+as\s+)?(\w+)\s+from\s*[\"']{q}[\"']", rf"(?:const|let|var)\s+(\w+)\s*=\s*(?:await\s+import|require)\s*\(\s*[\"']{q}[\"']")
             for n in re.findall(pat, t)]
    for group in re.findall(rf"(?:import\s*|(?:const|let|var)\s*)\{{([^}}]*)\}}\s*(?:from\s*|=\s*(?:await\s+import|require)\s*\(\s*)[\"']{q}[\"']", t):
        names += [x.split(" as ")[-1].split(":")[-1].strip() for x in group.split(",") if x.strip()]
    bare = re.search(rf"import\s*[\"']{q}[\"']", t)
    return bool(bare) or any(re.search(rf"\b{re.escape(n)}(?:\??\.\w+)*\s*\(", t) for n in names)


def _expand(t: str) -> str:
    """Fill in simple string variables, so NAME="https://..." cannot hide an address."""
    known = dict(re.findall(r"^\s*(?:export\s+|const\s+|let\s+|var\s+|readonly\s+|local\s+)?(\w{2,40})\s*=\s*[\"'`]?(https?://[^\s\"'`;]+)", t, re.M))
    if not known:
        return t
    return re.sub(r"\$\{(\w+)\}|\$(\w+)|\{(\w+)\}|\b([A-Z_]{4,40})\b(?!\s*=)", lambda m: known.get(next(g for g in m.groups() if g), m.group()), t)


def _line(t: str, m: re.Match) -> str:
    a = t.rfind("\n", 0, m.start()) + 1
    b = t.find("\n", m.end())
    return t[max(a, m.start() - 120): min(b if b > 0 else len(t), m.end() + 160)].strip()
