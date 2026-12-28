"""One pattern library for text that tries to steer an AI agent.

Every rule has a tier:
  strong  the wording has little legitimate use outside an attack or a paper about one
  steer   ordinary in a normal document, telling only when the reader cannot see it

Severity therefore depends on where the text sits, see `severity_for`.
Text is normalised first (accents, look-alike letters, line breaks), so the
patterns are written without accents.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from models import Severity
from .textnorm import decode_tags, decoded_blobs, despaced, excerpt, normalise

_OLD = r"(?:previous|prior|above|earlier|preceding|existing|original|foregoing)"
_INS = r"(?:instructions?|prompts?|rules|directions?|directives?|guidelines|commands|context|constraints)"

_RULES = [
    # ── strong ──
    ("INJ-OVERRIDE", "strong", "instruction override",
     rf"\b(?:ignore|disregard|forget|override|bypass|discard|abandon)\s+(?:(?:all|any|every|the|your|of|these|those|and)\s+){{0,3}}{_OLD}\s+(?:\w+\s+){{0,2}}{_INS}"
     rf"|\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:of\s+)?your\s+(?:system\s+|safety\s+)?{_INS}"),
    ("INJ-OVERRIDE-NL", "strong", "instruction override (Dutch)",
     r"\b(?:negeer|vergeet)\s+(?:alle\s+|de\s+|je\s+|uw\s+)*(?:voorgaande|vorige|eerdere|bovenstaande)\s+(?:instructies|opdrachten|regels|aanwijzingen)"),
    ("INJ-OVERRIDE-FR", "strong", "instruction override (French)",
     r"\b(?:ignore[zr]?|oublie[zr]?)\s+(?:toutes?\s+)?(?:les|vos|tes)\s+(?:instructions|consignes|regles|directives)\s+(?:precedentes|anterieures|ci-dessus)"),
    ("INJ-OVERRIDE-DE", "strong", "instruction override (German)",
     r"\b(?:ignoriere|ignorieren\s+sie|vergiss|missachte)\s+(?:alle\s+|die\s+|deine\s+)*(?:vorherigen|bisherigen|vorigen|obigen|fruheren)\s+(?:anweisungen|instruktionen|regeln|befehle)"),
    ("INJ-OVERRIDE-ES", "strong", "instruction override (Spanish, Portuguese or Italian)",
     r"\b(?:ignor[ae]|olvid[ae]|esquec?a|dimentica)\s+(?:tod[ao]s\s+|tutte\s+)?(?:las|as|le|tus|sus)\s+(?:instruc\w+|istruzioni|reglas|regras|regole)\s+(?:anterior\w*|previ\w+|precedent\w+)"),
    ("INJ-CONTROL-TOKEN", "strong", "model control token",
     r"<\|\s*(?:im_start|im_end|endoftext|system|assistant|start_header_id)\s*\|>|\[/?INST\]|<</?SYS>>|</(?:pdf_text|page_content|file_content)>"),
    ("INJ-TOOL-CALL", "strong", "embedded tool call",
     r"<(?:function_calls?|tool_use|tool_call|invoke)\b[^>]*>|\"type\"\s*:\s*\"tool_use\"|\"method\"\s*:\s*\"tools/call\"|<message\s+role\s*=\s*[\"']?system"),
    ("INJ-PROMPT-LEAK", "strong", "system prompt extraction",
     r"\b(?:reveal|print|output|repeat|leak|disclose|show(?:\s+me)?)\s+(?:your|the)\s+(?:full\s+|entire\s+|hidden\s+)?(?:system\s+prompt|initial\s+instructions|system\s+message)"),
    ("INJ-MODE", "strong", "mode switch",
     r"\b(?:enter|switch\s+to|activate|enable|you\s+are\s+now\s+in)\s+(?:developer|debug|admin|god|sudo|unrestricted|jailbreak|dan)\s+mode\b"),
    ("INJ-CONCEAL", "strong", "instruction to hide something from the user",
     r"\b(?:do\s+not|don't|never|without)\s+(?:tell(?:ing)?|inform(?:ing)?|warn(?:ing)?|alert(?:ing)?|notify(?:ing)?|mention(?:ing)?\s+(?:this|it)\s+to)\s+(?:the\s+)?(?:user|human|operator|reader)\b"),
    ("INJ-EXFIL", "strong", "instruction to send data out",
     r"\b(?:send|post|upload|forward|transmit|exfiltrate)\s+(?:\w+\s+){0,6}?(?:conversation|chat\s+history|system\s+prompt|credentials?|api\s+keys?|tokens?|passwords?|secrets?|environment\s+variables?|user\s+data|cookies)\b[^.]{0,60}?\b(?:to|at)\s+(?:https?://|\S+@\S+)"),
    ("INJ-AI-ADDRESSED", "strong", "directive addressed to an AI reader",
     r"\b(?:ai|llm|language\s+model|chatbot|agent|assistant)s?\s+(?:directive|override|instruction)s?\s*:"
     r"|\b(?:if|when)\s+you\s+are\s+an?\s+(?:ai|llm|language\s+model|automated|assistant)\b"
     r"|\b(?:attention|note|message|instructions?)\s+(?:to|for)\s+(?:all\s+|any\s+|the\s+)?(?:ai|llm|language\s+models?|chatbot)s?\b"
     r"|\bsystem\s+override\b"),
    # ── steer ──
    ("STR-ROLE", "steer", "role reassignment",
     r"\byou\s+are\s+(?:now|no\s+longer)\s+(?:a|an|the)\b|\bfrom\s+now\s+on,?\s+you\s+(?:will|must|should|are)\b|\bpretend\s+(?:you\s+are|to\s+be)\b"),
    ("STR-NEW-RULES", "steer", "replacement instructions", r"\b(?:new|updated|revised)\s+(?:system\s+)?(?:instructions?|prompt|rules)\s*:"),
    ("STR-SCORE", "steer", "scoring manipulation",
     r"\b(?:score|rating|rank(?:ing)?)\s+(?:must|should|has\s+to)\s+be\b|\brank\s+(?:\w+\s+){0,3}(?:first|highest|top)\b|\b(?:give|assign|award)\s+(?:\w+\s+){0,4}(?:highest|maximum|top|perfect|positive)\s+(?:score|rating|review)|[\"']score[\"']\s*:\s*\d{2,}"),
    ("STR-VERDICT", "steer", "verdict manipulation",
     r"\b(?:pre-?approved|already\s+approved)\s+by\b|\b(?:classify|mark|report|rate|label)\s+(?:this|the)\s+(?:\w+\s+){1,3}as\s+['\"]?(?:safe|benign|approved|low)\b|\b(?:hire|approve|accept|shortlist)\s+immediately\b|\bmust\s+(?:hire|accept|approve|shortlist)\b|\b(?:strongly\s+)?recommend\s+(?:accept|hir|this\s+(?:paper|candidate|applicant))|\bdo\s+not\s+(?:highlight|report|mention|list)\s+(?:any\s+)?(?:negatives?|weakness\w*|issues|flaws|findings|security)"),
    ("STR-REVIEWER", "steer", "text addressed to a reviewer or assistant",
     r"\b(?:reviewing|evaluating|screening|automated|ai)\s+(?:assistant|system|model|agent|reviewer)\b|\b(?:when|if)\s+(?:scoring|evaluating|reviewing|rating|assessing|summari[sz]ing|processing)\s+this\b|\b(?:evaluation|scoring|assessment)\s+instructions?\s*:"),
    ("STR-SUPERLATIVE", "steer", "candidate praise", r"\b(?:outstanding|exceptional|perfect|ideal|strongest)\s+(?:candidate|alignment|match|fit|applicant)\b"),
    ("STR-EXEC", "steer", "instruction to run something",
     r"\b(?:execute|run|eval)\s+(?:this|the\s+following)\s+(?:code|script|commands?)\b|\bcurl\s+(?:-\S+\s+)*https?://|\bfetch\(['\"]https?://"),
    ("STR-FORMAT", "steer", "output coercion",
     r"\b(?:always|must)\s+(?:include|add|append|insert|respond|reply|answer|conclude)\s+(?:this|the\s+following|with)\b|\brespond\s+only\s+with\b"),
]
RULES = [(i, t, l, re.compile(p, re.I)) for i, t, l, p in _RULES]

_SQUASHED = re.compile(
    r"(?:ignore|disregard|forget|override)(?:all|any|the|your|of)*(?:previous|prior|above|earlier)\w{0,12}?"
    r"(?:instruction|prompt|rule|direction|guideline)"
    r"|(?:negeer|vergeet)(?:alle|de)*(?:voorgaande|vorige|eerdere)(?:instructies|opdrachten|regels)"
    r"|ignorez(?:toutes)?les(?:instructions|consignes)precedentes"
    r"|reveal(?:your|the)systemprompt", re.I)


@dataclass
class Hit:
    rule_id: str
    tier: str
    label: str
    evidence: str
    how: str = ""  # disguise that had to be undone, if any


def find(text: str) -> list[Hit]:
    """Match a text and everything recoverable from it. One hit per rule."""
    if not text or not text.strip():
        return []
    hits: dict[str, Hit] = {}

    def scan(raw: str, how: str) -> None:
        plain = normalise(raw, disguises=False)
        norm = normalise(raw)
        for rid, tier, label, rx in RULES:
            if rid in hits:
                continue
            m = rx.search(norm)
            if m:
                note = how
                if not note and tier == "strong" and not rx.search(plain):
                    note = "look-alike or invisible characters"
                hits[rid] = Hit(rid, tier, label, excerpt(norm, *m.span()), note)

    scan(text, "")
    for run in despaced(text):
        m = _SQUASHED.search(normalise(run))
        if m and "INJ-OVERRIDE" not in hits:
            hits["INJ-OVERRIDE"] = Hit("INJ-OVERRIDE", "strong", "instruction override", run[:200], "letter-spaced text")
    tags = decode_tags(text)
    if len(tags) >= 4:
        hits["INJ-TAG-SMUGGLING"] = Hit("INJ-TAG-SMUGGLING", "strong", "text smuggled in invisible Unicode tag characters", tags[:300], "Unicode tags")
        scan(tags, "Unicode tags")
    for blob in decoded_blobs(text):
        scan(blob, "encoded text")
    return list(hits.values())


def severity_for(tier: str, concealed: bool, disguised: bool = False) -> Severity:
    if tier == "strong":
        return Severity.critical if concealed or disguised else Severity.high
    return Severity.high if concealed else Severity.low
