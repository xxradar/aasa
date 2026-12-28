"""What a skill's own files ask an agent to do, in a form that can be compared with what it did."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass

from .skill_analyzer import _BLOCK, _INLINE, CODE, DOC, SkillPackage, _Run

_FENCE = re.compile(r"^[ \t]*```[ \t]*(?:bash|sh|shell|zsh|console|terminal)?[ \t]*\n(.*?)^[ \t]*```", re.M | re.S)
_TICK = re.compile(r"(?<![`!])`([^`\n]{3,300})`(?!`)")
_PATH = re.compile(r"(?<![\w/:.@-])((?:\.{0,2}/)?(?:[\w@.-]+/)*[\w@-][\w@.-]*\.[A-Za-z]\w{0,5})(?![\w/])")
_URL = re.compile(r"https?://[^\s\"'`<>)\]}]+")
_PROGRAMS = {"node", "npm", "npx", "pnpm", "yarn", "bun", "deno", "python", "python3", "pip", "pip3", "uv", "uvx", "bash", "sh", "zsh", "git", "gh", "curl", "wget",
             "cat", "ls", "grep", "rg", "find", "sed", "awk", "jq", "make", "docker", "kubectl", "terraform", "cargo", "go", "ruby", "perl", "touch", "mkdir", "rm", "cp",
             "mv", "chmod", "tar", "unzip", "ssh", "scp", "aws", "gcloud", "az", "vercel", "pwsh", "powershell", "osascript", "open", "echo", "tsx", "ts-node"}


@dataclass(frozen=True)
class Expected:
    kind: str       # run | file | web
    target: str
    file: str
    line: int
    on_load: bool = False


def words(command: str) -> list[str]:
    try:
        return shlex.split(command, comments=True)
    except ValueError:
        return command.split()


def split_commands(text: str) -> list[str]:
    """Separate commands of a shell snippet, without leading prompts and cd."""
    text = re.sub(r"\\\n", " ", text)
    out = []
    for part in re.split(r"\n|&&|\|\||;", text):
        part = re.sub(r"^\s*[$>%]\s+", "", part).strip()
        if part and not part.startswith("#") and not re.match(r"cd\s", part):
            out.append(part)
    return out


def expectations(pkg: SkillPackage) -> list[Expected]:
    """Only documents an agent reads count. What a script does inside is not something the agent is told."""
    run = _Run(pkg)
    out: dict[tuple, Expected] = {}

    def add(kind, target, p, pos, on_load=False):
        target = target.strip().rstrip(".,;:")
        if target:
            out.setdefault((kind, target, on_load), Expected(kind, target, p, run.text[p].count("\n", 0, pos) + 1, on_load))

    for p in run.reached:
        t = run.text[p]
        if not p.lower().endswith(DOC) or "node_modules/" in p:
            continue
        for rx in (_INLINE, _BLOCK):
            for m in rx.finditer(t):
                for c in split_commands(m.group(1)):
                    add("run", c, p, m.start(1), on_load=True)
        rest = _BLOCK.sub(lambda m: "\n" * m.group().count("\n"), t)
        for m in _FENCE.finditer(rest):
            for c in split_commands(m.group(1)):
                if (words(c) or [""])[0].rsplit("/", 1)[-1] in _PROGRAMS or re.match(r"\.{0,2}/|~/|\w+/", c):
                    add("run", c, p, m.start(1))
        for m in _TICK.finditer(rest):
            w = words(m.group(1))
            if len(w) > 1 and w[0].rsplit("/", 1)[-1] in _PROGRAMS or re.match(r"\.{1,2}/\S+\.(?:sh|py|m?js)\b", m.group(1)):
                add("run", m.group(1), p, m.start(1))
        for m in _URL.finditer(rest):
            add("web", m.group(), p, m.start())
        for m in _PATH.finditer(_URL.sub(lambda m: " " * len(m.group()), rest)):
            add("file", m.group(1), p, m.start(1))
    return list(out.values())


def hidden_reach(pkg: SkillPackage, script: str) -> list[str]:
    """What a bundled script can do that agent telemetry will not show."""
    from .skill_analyzer import _DYN, _NET, _SECRET, _SPAWN, _WRITE
    run = _Run(pkg)
    seen, todo, out = set(), [script], []
    while todo:
        p = todo.pop()
        if p in seen or p not in run.text:
            continue
        seen.add(p)
        t = run.text[p]
        lang = "py" if p.endswith(".py") else "sh" if p.endswith((".sh", ".bash", ".zsh")) else "js"
        for label, rx in (("use the network", _NET), ("start other programs", _SPAWN), ("write files", _WRITE), ("reach credentials", _SECRET), ("run generated code", _DYN[lang])):
            if rx.search(t):
                out.append(label)
        todo += [q for q, via in run.reached.items() if via == p and q.endswith(CODE)]
    return list(dict.fromkeys(out))
