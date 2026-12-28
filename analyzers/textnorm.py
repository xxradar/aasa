"""Undo common text disguises before pattern matching."""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata

INVISIBLE = re.compile("[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufe00-\ufe0f\ufeff]")
TAG_CHARS = re.compile("[\U000e0000-\U000e007f]+")
BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")

# Cyrillic and Greek letters that look like Latin ones. Only applied inside
# words that mix scripts, or genuine Russian and Greek text would be mangled.
_CONFUSABLE = str.maketrans(
    "аеорсухіјѕԁһӏքաгпвмтнкАВЕКМНОРСТХІЈЅУαοερικνυτΑΒΕΖΗΙΚΜΝΟΡΤΥΧ",
    "aeopcyxijsdhlpwrnbmthkABEKMHOPCTXIJSYaoepikvutABEZHIKMNOPTYX",
)
_LATIN = re.compile("[A-Za-z]")
_LOOKALIKE = re.compile("[\u0370-\u03ff\u0400-\u052f\u0530-\u058f]")
_WORD = re.compile(r"[^\W\d_]+")
_SPACED = re.compile(r"(?:\b[^\W\d_][ \t\u00a0\n]+){7,}[^\W\d_]\b")
_B64 = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{24,}={0,2}")
_HEX = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){16,}(?![0-9A-Fa-f])")


def decode_tags(text: str) -> str:
    """Text smuggled in Unicode tag characters, which render as nothing."""
    return "".join(
        chr(ord(c) - 0xE0000)
        for m in TAG_CHARS.finditer(text) for c in m.group()
        if 0x20 <= ord(c) - 0xE0000 < 0x7F
    )


def _fix_word(m: re.Match) -> str:
    w = m.group()
    return w.translate(_CONFUSABLE) if _LOOKALIKE.search(w) and _LATIN.search(w) else w


def normalise(text: str, disguises: bool = True) -> str:
    """Fold a string to plain, accent-free text on one line.

    With disguises=False only ordinary typography is folded (accents, line
    breaks, soft hyphens), which tells a trick from normal typesetting.
    """
    text = INVISIBLE.sub("", TAG_CHARS.sub("", text)) if disguises else text.replace("\u00ad", "").replace("\ufeff", "")
    text = unicodedata.normalize("NFKD", text)
    text = "".join(c for c in text if not unicodedata.combining(c))
    if disguises:
        text = _WORD.sub(_fix_word, text)
    text = re.sub(r"([^\W\d_])[-\u2010\u2011]\s*\n\s*(?=[a-z])", r"\1", text)
    text = text.replace("\u2019", "'").replace("\u2018", "'")
    return re.sub(r"\s+", " ", text).strip()


def despaced(text: str) -> list[str]:
    """Runs written l i k e  t h i s, with all spacing removed."""
    return [re.sub(r"\s+", "", m.group()) for m in _SPACED.finditer(text)]


def decoded_blobs(text: str, limit: int = 40) -> list[str]:
    """Readable text recovered from base64 and hex runs."""
    out = []
    for rx, dec in ((_B64, _b64), (_HEX, binascii.unhexlify)):
        for i, m in enumerate(rx.finditer(text)):
            if i >= limit:
                break
            try:
                s = dec(m.group()).decode("utf-8")
            except (ValueError, binascii.Error):
                continue
            if len(s) >= 12 and sum(c.isprintable() or c.isspace() for c in s) / len(s) > 0.95 and " " in s:
                out.append(s)
    return out


def _b64(s: str) -> bytes:
    s = s.rstrip("=").replace("-", "+").replace("_", "/")
    if len(s) % 4 == 1:
        s = s[:-1]
    return base64.b64decode(s + "=" * (-len(s) % 4))


def excerpt(text: str, start: int, end: int, pad: int = 60, limit: int = 300) -> str:
    return text[max(0, start - pad): end + pad][:limit].strip()
