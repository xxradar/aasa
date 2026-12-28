"""Bounded, in-memory reading of archives and Office files. Nothing touches disk."""

from __future__ import annotations

import io
import re
import tarfile
import zipfile
import zlib
from html import unescape

MAX_FILES = 2_000
MAX_FILE = 8_000_000
MAX_TOTAL = 60_000_000


class ArchiveError(ValueError):
    pass


def _clean(name: str) -> str | None:
    """Normalised relative path, or None when it would escape the root."""
    name = name.replace("\\", "/")
    if name.startswith("/") or re.match(r"[A-Za-z]:", name) or "\0" in name:
        return None
    parts = [p for p in name.split("/") if p not in ("", ".")]
    return None if ".." in parts else "/".join(parts)


def unpack(data: bytes) -> tuple[dict[str, bytes], list[str]]:
    """Return files and a list of things that were wrong or skipped."""
    files: dict[str, bytes] = {}
    notes: list[str] = []
    total = 0

    def add(name, size, is_link, read):
        nonlocal total
        path = _clean(name)
        if path is None:
            notes.append(f"unsafe path: {name[:120]}")
            return
        if is_link:
            notes.append(f"link not followed: {path[:120]}")
            return
        if len(files) >= MAX_FILES:
            raise ArchiveError(f"more than {MAX_FILES} files")
        if size > MAX_FILE:
            notes.append(f"too large, not read: {path[:120]} ({size} bytes)")
            return
        body = read(MAX_FILE + 1)
        total += len(body)
        if len(body) > MAX_FILE or total > MAX_TOTAL:
            raise ArchiveError("unpacks to more than the size limit")
        if path in files:
            notes.append(f"duplicate path: {path[:120]}")
        files[path] = body

    try:
        if data[:2] == b"PK":
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for i in z.infolist():
                    if i.is_dir():
                        continue
                    if i.flag_bits & 1:
                        notes.append(f"encrypted, not read: {i.filename[:120]}")
                        continue
                    link = (i.external_attr >> 16) & 0o170000 == 0o120000
                    with z.open(i) as f:
                        add(i.filename, i.file_size, link, f.read)
        else:
            if data[:2] == b"\x1f\x8b":  # inflate with a ceiling first, so a bomb cannot spin the tar reader
                z = zlib.decompressobj(31)
                data = z.decompress(data, 2 * MAX_TOTAL)
                if z.unconsumed_tail:
                    raise ArchiveError("unpacks to more than the size limit")
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as t:
                for m in t:
                    if m.isdir():
                        continue
                    if not m.isfile():
                        add(m.name, 0, True, None)
                        continue
                    add(m.name, m.size, False, t.extractfile(m).read)
    except ArchiveError:
        raise
    except Exception as e:  # corrupt input raises many types here
        raise ArchiveError(f"cannot be read as an archive: {type(e).__name__}") from e
    return files, notes


def is_archive(data: bytes) -> bool:
    return data[:4] == b"PK\x03\x04" or data[:2] == b"\x1f\x8b" or data[257:262] == b"ustar"


def office_text(files: dict[str, bytes]) -> str:
    """Text of an unpacked .docx, .pptx, .xlsx or .odt."""
    out = []
    for name, body in files.items():
        if name.endswith(".xml") and re.match(r"(?:word|ppt|xl|docProps|customXml)/|content\.xml|meta\.xml", name):
            s = body.decode("utf-8", "replace")
            s = re.sub(r"</(?:w:p|a:p|text:p|si|row)>", "\n", s)
            out.append(unescape(re.sub(r"<[^>]+>", "", s)))
    return "\n".join(out)


def is_office(files: dict[str, bytes]) -> bool:
    return "[Content_Types].xml" in files or any(n.startswith(("word/", "ppt/", "xl/")) for n in files) or "content.xml" in files


def as_text(data: bytes) -> str | None:
    """Decode if this is plausibly text."""
    if not data:
        return ""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    head = data[:8192]
    if b"\0" in head:
        return None
    s = data.decode("utf-8", "replace")
    return None if s[:8192].count("\ufffd") > len(s[:8192]) * 0.1 else s


NATIVE = {b"MZ": "Windows executable", b"\x7fELF": "Linux executable", b"\xcf\xfa\xed\xfe": "macOS executable",
          b"\xce\xfa\xed\xfe": "macOS executable", b"\xca\xfe\xba\xbe": "macOS or Java binary", b"\0asm": "WebAssembly module"}


def native_kind(data: bytes) -> str | None:
    return next((k for magic, k in NATIVE.items() if data.startswith(magic)), None)
