#!/usr/bin/env python3
"""From a skill to what the agent really did: joins AASA's reading of a skill with Claude Code telemetry.

    python skilltrace.py collect --out events.jsonl     # prints the settings Claude Code needs
    python skilltrace.py report events.jsonl --skills .claude/skills ~/.claude/skills

Every tool call gets one of four levels. None of them claims more than the data shows.

  matched      a skill was active for the request, and its files ask for this action
  active only  a skill was active for the request, but its files do not mention this action
  no skill     the request is known and no skill was active for it
  unknown      the call cannot be tied to a request, or the skill cannot be compared

"matched" is still not proof of cause: the user may have asked for the same thing,
and prompts are not recorded.
"""

from __future__ import annotations

import argparse
import gzip
import http.server
import json
import os
import re
import sys
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

# ── Collecting ────────────────────────────────────────────────────────

KEEP_EVENTS = {"skill_activated", "tool_decision", "tool_result", "api_request"}
KEEP = {"event.name", "event.timestamp", "event.sequence", "session.id", "prompt.id", "request_id", "tool_use_id", "tool_name", "decision", "source", "decision_type",
        "decision_source", "success", "error_type", "skill.name", "skill.source", "skill.kind", "invocation_trigger", "plugin.name", "marketplace.name", "query_source",
        "permission_mode", "tool_source"}
KEEP_INPUT = {"file_path", "path", "notebook_path", "command", "url", "skill", "mcp_server_name", "mcp_tool_name"}
_SECRET_TEXT = re.compile(
    r"(?i)(bearer\s+|basic\s+)[\w.~+/=-]{8,}|\b(?:sk|pk|rk|ghp|gho|ghs|github_pat|glpat|xox[abprs])[-_][\w-]{10,}|\bAKIA[A-Z0-9]{12,}|\beyJ[\w-]{10,}\.[\w-]+\.[\w-]*"
    r"|((?:api[_-]?key|token|secret|passw(?:or)?d|pwd)[\"']?\s*[=:]\s*)[^\s\"'&]{4,}|(://[^/\s:@]+:)[^/\s@]+(?=@)")


CUT = re.compile(r"…\[\d+ chars\]\s*$")


def shorten(s: str, limit: int = 2000) -> str:
    return s if len(s) <= limit else f"{s[:limit]}…[{len(s)} chars]"


def redact(s: str) -> str:
    return _SECRET_TEXT.sub(lambda m: next((g for g in m.groups() if g), "") + "[redacted]", s)


def clean(event: dict) -> dict | None:
    """Keep listed fields only. Identity, prompts, answers and tool output never get written."""
    if event.get("event.name") not in KEEP_EVENTS:
        return None
    out = {k: v for k, v in event.items() if k in KEEP}
    d = {}
    for key in ("tool_parameters", "tool_input"):    # a refused call only has the former
        try:
            d |= json.loads(event[key]) if isinstance(event.get(key), str) else dict(event.get(key) or {})
        except (ValueError, TypeError):
            continue
    # Claude Code cuts long commands off. Take the copy that says most.
    if cmds := [str(d[k]) for k in ("command", "full_command") if d.get(k)]:
        d["command"] = max(cmds, key=lambda c: (not CUT.search(c), len(c)))
    if d := {k: shorten(redact(str(v))) for k, v in d.items() if k in KEEP_INPUT}:
        out["input"] = d
    return out


def _value(v: dict):
    return next(iter(v.values()), None) if isinstance(v, dict) else v


def flatten(body: dict) -> list[dict]:
    """Log records of an OTLP/JSON request as flat dicts."""
    out = []
    for r in body.get("resourceLogs", []):
        for s in r.get("scopeLogs", []):
            for rec in s.get("logRecords", []):
                out.append({a["key"]: _value(a.get("value")) for a in rec.get("attributes", []) if "key" in a})
    return out


def collect(out: Path, port: int) -> None:
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    sink = os.fdopen(fd, "a", buffering=1)

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            if n > 20_000_000:
                return self.reply(413)
            data = self.rfile.read(n)
            if "json" not in (self.headers.get("Content-Type") or ""):
                print("Got a format other than JSON. Set OTEL_EXPORTER_OTLP_PROTOCOL=http/json", file=sys.stderr)
                return self.reply(415)
            try:
                if self.headers.get("Content-Encoding") == "gzip":
                    data = gzip.decompress(data)
                for e in flatten(json.loads(data)):
                    if c := clean(e):
                        sink.write(json.dumps(c) + "\n")
            except (ValueError, OSError, AttributeError, TypeError):
                return self.reply(400)
            self.reply(200)

        def reply(self, code):
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"Listening on 127.0.0.1:{port}, writing {out}. In the shell that starts Claude Code:\n\n{settings_text(port)}\n\nStop with Ctrl-C.", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


def settings_text(port: int) -> str:
    return "\n".join(f"export {x}" for x in (
        "CLAUDE_CODE_ENABLE_TELEMETRY=1", "OTEL_LOGS_EXPORTER=otlp", "OTEL_METRICS_EXPORTER=none", "OTEL_EXPORTER_OTLP_PROTOCOL=http/json",
        f"OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:{port}",
        "OTEL_LOG_TOOL_DETAILS=1        # paths and commands, needed to compare; without it no call can be 'matched'",
        "OTEL_LOG_USER_PROMPTS=0", "OTEL_LOG_ASSISTANT_RESPONSES=0"))


# ── Reading skills ────────────────────────────────────────────────────

@dataclass
class Known:
    pkg: object
    folder: Path
    expected: list
    changed: float      # newest file time
    verdict: str
    findings: list


def frontmatter_name(pkg) -> str:
    m = re.search(rb"^name:\s*[\"']?([^\"'\r\n]+)", pkg.files.get("SKILL.md", b"")[:4000], re.M)
    return m.group(1).decode("utf-8", "replace").strip() if m else pkg.name


def load_skills(paths: list[str]) -> dict[str, list[Known]]:
    from crawler import skill_source
    pkgs = []
    for p in paths:
        try:
            pkgs += skill_source.from_path(p)
        except skill_source.SourceError as e:
            print(f"{p}: {e}", file=sys.stderr)
    return know(pkgs, lambda f: f.stat().st_mtime if f.is_file() else 0)


def load_uploaded(files: dict[str, tuple[bytes, float]]) -> dict[str, list[Known]]:
    """Skills sent by a browser: path -> (content, time of last change)."""
    from analyzers.skill_analyzer import split_packages
    return know(split_packages({p: b for p, (b, _) in files.items()}, "upload"),
                lambda f: files.get(f.as_posix().removeprefix("upload/"), (b"", 0))[1])


def know(pkgs: list, changed) -> dict[str, list[Known]]:
    from analyzers.skill_analyzer import SkillAnalyzer
    from analyzers.skill_expectations import expectations
    out: dict[str, list[Known]] = defaultdict(list)
    for pkg, rep in zip(pkgs, SkillAnalyzer().analyze_all(pkgs) if pkgs else []):
        base, _, sub = pkg.source.partition("#")
        folder = Path(base).expanduser() / sub
        k = Known(pkg, folder, expectations(pkg), max((changed(folder / f) for f in pkg.files), default=0), rep.verdict, rep.findings)
        for n in {frontmatter_name(pkg), pkg.name}:
            out[n].append(k)
    return out


# ── Matching ──────────────────────────────────────────────────────────

def _norm(p: str) -> str:
    return re.sub(r"^(?:\./)+", "", p.replace("\\", "/"))


def _bundled(k: Known, path: str) -> str | None:
    """The skill's own file behind a path, if it is one."""
    path = _norm(path)
    for f in k.pkg.files:
        if path.endswith(f"{k.folder.name}/{f}"):
            return f
    return None


def _same_command(asked: str, did: str) -> bool:
    a, d = re.sub(r"\s+", " ", asked).strip(), re.sub(r"\s+", " ", did).strip()
    if "<" in a or "{" in a or "..." in a:          # a template: compare up to the first placeholder
        a = re.split(r"[<{]|\.\.\.", a)[0].strip()
        ok = len(a.split()) >= 2 and d.startswith(a)
    else:
        ok = bool(a) and (d == a or d.startswith(a + " "))
    # Extra arguments are fine. A pipe, redirect or substitution the skill did not ask for is another action.
    return ok and not re.search(r"[|&<>`]|\$[({]", d[len(a):])


def match(k: Known, tool: str, inp: dict) -> tuple[str, str]:
    """Return (where the skill asks for it, bundled script that was run)."""
    from analyzers.skill_expectations import split_commands, words
    if tool == "Bash" and inp.get("command"):
        cmds = split_commands(inp["command"])
        script = next((b for c in cmds for w in words(c) if (b := _bundled(k, w))), "")
        hits = []
        for c in cmds:
            plain = " ".join(re.sub(rf"^.*/{re.escape(k.folder.name)}/", "", w) for w in words(c))
            e = next((e for e in k.expected if e.kind == "run" and not e.on_load and (
                _same_command(e.target, c) or _same_command(" ".join(re.sub(rf"^.*/{re.escape(k.folder.name)}/", "", w) for w in words(e.target)), plain))), None)
            hits.append(e)
        if hits and all(hits):                       # one asked-for command must not vouch for the rest of the line
            return f"{hits[0].file}:{hits[0].line}", script
        return "", script
    if t := inp.get("mcp_tool_name"):
        full = f"mcp__{inp.get('mcp_server_name', '')}__{t}"
        names = [full] + ([t] if re.search(r"[_-]", t) else [])     # a bare "search" says too little
        for f, b in k.pkg.files.items():
            if f.lower().endswith(".md"):
                for n, line in enumerate(b.decode("utf-8", "replace").splitlines(), 1):
                    if any(re.search(rf"(?<![\w-]){re.escape(x)}(?![\w-])", line) for x in names):
                        return f"{f}:{n}", ""
        return "", ""
    if inp.get("url"):
        u = inp["url"]
        e = next((e for e in k.expected if e.kind == "web" and (u == e.target or u.startswith(e.target.rstrip("/") + "/"))), None)
        return (f"{e.file}:{e.line}", "") if e else ("", "")
    path = inp.get("file_path") or inp.get("notebook_path") or inp.get("path")
    if path:
        if own := _bundled(k, path):
            if own.lower() == "skill.md":
                return "SKILL.md", ""
        p = _norm(path)
        e = next((e for e in k.expected if e.kind == "file" and (p == _norm(e.target) or p.endswith("/" + _norm(e.target).lstrip("/")))), None)
        return (f"{e.file}:{e.line}", "") if e else ("", "")
    return "", ""


@dataclass
class Call:
    session: str
    prompt: str
    time: str
    tool: str
    target: str
    decision: str
    result: str
    level: str
    skill: str = ""
    why: str = ""
    asked_at: str = ""
    not_visible: list[str] = field(default_factory=list)


@dataclass
class Activation:
    session: str
    prompt: str
    time: str
    skill: str
    trigger: str
    origin: str
    folder: str = ""
    fingerprint: str = ""
    verdict: str = ""
    problem: str = ""                # why the files on disk cannot stand for what ran
    on_load: list[str] = field(default_factory=list)
    silent_turns: int = 0


def _when(e: dict) -> float:
    try:
        return datetime.fromisoformat(str(e.get("event.timestamp")).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def bind(name: str, at: float, skills: dict[str, list[Known]], origin: str = "") -> tuple[Known | None, str]:
    """The skill on disk that a name in the telemetry stands for, or why there is none."""
    if origin == "mcp":
        return None, "it comes from an MCP server and is not on disk"
    got = skills.get(name, [])
    plugin, _, short = name.rpartition(":")
    if plugin and not got:                           # plugin skills are logged as plugin:skill
        same = skills.get(short, [])
        got = [k for k in same if plugin in k.folder.parent.parts]
        if same and not got:
            return None, f"the skill given with this name is not from plugin {plugin}"
    elif len(got) > 1:                               # a plugin may hold a copy of your own skill
        got = [k for k in got if "plugins" not in k.folder.parts] or got
    if not got:
        return None, "its files were not given"
    if len({k.pkg.fingerprint for k in got}) > 1:
        return None, f"{len(got)} different skills have this name"
    if at and got[0].changed > at + 1:
        return None, "its files changed after this event"
    return got[0], ""


def analyze(events: list[dict], skills: dict[str, list[Known]]) -> tuple[list[Activation], list[Call]]:
    from analyzers.skill_expectations import hidden_reach
    events = sorted(events, key=lambda e: (_when(e), int(e.get("event.sequence") or 0)))
    api = {e["request_id"]: e for e in events if e.get("event.name") == "api_request" and e.get("request_id")}
    results = {e["tool_use_id"]: e for e in events if e.get("event.name") == "tool_result" and e.get("tool_use_id")}
    decided = {e.get("request_id") for e in events if e.get("event.name") in ("tool_decision", "tool_result")}

    loading = {e.get("request_id") for e in events if e.get("event.name") == "tool_decision" and e.get("tool_name") == "Skill" and e.get("decision") == "accept"}
    origins = {e.get("skill.name"): e.get("skill.source", "") for e in events if e.get("event.name") == "skill_activated"}

    acts: list[Activation] = []
    for e in (e for e in events if e.get("event.name") == "skill_activated"):
        prompt = e.get("prompt.id", "")
        name = e.get("skill.name", "")
        if name in ("custom_skill", "third-party", ""):   # masked here, sometimes spelled out on the request
            name = next((a["skill.name"] for a in api.values() if a.get("prompt.id") == prompt and a.get("skill.name") not in (None, "", "custom_skill", "third-party")), name)
        k, problem = bind(name, _when(e), skills, e.get("skill.source", ""))
        a = Activation(e.get("session.id", ""), prompt, e.get("event.timestamp", ""), name, e.get("invocation_trigger", ""), e.get("skill.source", ""), problem=problem)
        if k:
            a.folder, a.fingerprint, a.verdict = str(k.folder), k.pkg.fingerprint[:16], k.verdict
            a.on_load = [f"{x.target}  ({x.file}:{x.line})" for x in k.expected if x.on_load]
        # A request that was followed by another one asked for a tool. If no tool event names it, something was not logged.
        mine = [r for r in api.values() if r.get("prompt.id") == prompt and r.get("skill.name") == name]
        mine.sort(key=_when)
        a.silent_turns = sum(r["request_id"] not in decided for r in mine[:-1])
        acts.append(a)

    calls: list[Call] = []
    for d in (e for e in events if e.get("event.name") == "tool_decision" and e.get("tool_name") != "Skill"):
        r = results.get(d.get("tool_use_id"), {})
        inp = r.get("input") or d.get("input") or {}
        tool = d.get("tool_name", "")
        if inp.get("mcp_tool_name"):
            tool = f"MCP {inp.get('mcp_server_name', '?')}/{inp['mcp_tool_name']}"
        target = inp.get("command") or inp.get("url") or inp.get("file_path") or inp.get("notebook_path") or inp.get("path") or ""
        c = Call(d.get("session.id", ""), d.get("prompt.id", ""), d.get("event.timestamp", ""), tool, target, d.get("decision", ""),
                 {"true": "ok", "false": "failed"}.get(str(r.get("success")).lower(), "no result"), "unknown")
        calls.append(c)
        req = api.get(d.get("request_id"))
        if not req:
            c.why = "no API request event for this call"
            continue
        c.skill = req.get("skill.name") or ""
        if not c.skill:
            c.level, c.why = "no skill", ("chosen in the same reply that loaded a skill, so before Claude had read it"
                                          if d.get("request_id") in loading else "no skill was active for the request")
            continue
        k, problem = bind(c.skill, _when(d), skills, origins.get(c.skill, ""))
        if not k:
            c.why = f"skill was active, but {problem}"
            continue
        if not target and not inp.get("mcp_tool_name"):
            c.why = "skill was active, but the target was not logged"
            continue
        c.asked_at, script = match(k, c.tool, inp)
        if script:
            c.not_visible = hidden_reach(k.pkg, script)
        if c.asked_at and CUT.search(target):
            c.asked_at, c.why = "", "the start fits what the skill asks for, but the log cuts the command off"
            continue
        c.level = "matched" if c.asked_at else "active only"
        c.why = "the skill's files ask for this" if c.asked_at else "the skill's files do not mention this"
    return acts, calls


# ── Report ────────────────────────────────────────────────────────────

def show(acts: list[Activation], calls: list[Call]) -> str:
    out = []
    for prompt in dict.fromkeys([a.prompt for a in acts] + [c.prompt for c in calls]):
        mine_a, mine_c = [a for a in acts if a.prompt == prompt], [c for c in calls if c.prompt == prompt]
        first = (mine_a or mine_c)[0]
        out.append(f"\nPrompt {prompt[:8]}  session {first.session[:8]}  {first.time[:19]}")
        for a in mine_a:
            out.append(f"  skill {a.skill}  started by {a.trigger or '?'}  from {a.origin or '?'}")
            out.append(f"    files: {a.folder}  fingerprint {a.fingerprint}  AASA: {a.verdict}" if a.folder else f"    files: cannot be compared, {a.problem}")
            for x in a.on_load:
                out.append(f"    NOT LOGGED BY CLAUDE CODE: runs while the skill loads: {x}")
            if a.silent_turns:
                out.append(f"    {a.silent_turns} request(s) led to a tool call that left no event. A refused call looks like this.")
        for c in mine_c:
            state = c.result if c.decision == "accept" else "REFUSED"
            out.append(f"  {c.level:12}{c.tool} {c.target[:110].replace(chr(10), ' ')}  [{state}]")
            out.append(f"              {c.why}{': ' + c.asked_at if c.asked_at else ''}{' (' + c.skill + ')' if c.skill else ''}")
            if c.not_visible:
                out.append(f"              the script's code can {', '.join(c.not_visible)}. Whether it did is not logged.")
    if calls:
        out.append("\nTools called: " + ", ".join(f"{t} {n}" for t, n in Counter(c.tool for c in calls).most_common()))
    n = Counter(c.level for c in calls)
    out.append(f"\n{len(calls)} tool calls: " + ", ".join(f"{n[x]} {x}" for x in ("matched", "active only", "no skill", "unknown") if n[x]) if calls else "\nNo tool calls.")
    return "\n".join(out)


def read_events(text: str) -> list[dict]:
    events = []
    for line in text.splitlines():
        try:
            if e := clean(d := json.loads(line)):
                if isinstance(d.get("input"), dict):
                    e["input"] = {k: shorten(redact(str(v)), 2100) for k, v in d["input"].items() if k in KEEP_INPUT}
                events.append(e)
        except (ValueError, AttributeError):
            continue
    return events


def as_dict(acts: list[Activation], calls: list[Call]) -> dict:
    return {"generated": datetime.now(timezone.utc).isoformat(), "activations": [asdict(x) for x in acts], "calls": [asdict(x) for x in calls]}


def main() -> int:
    os.environ.setdefault("AASA_RESULTS_DIR", "/tmp/aasa-trace")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect", help="receive events on this machine")
    c.add_argument("--out", type=Path, default=Path("events.jsonl"))
    c.add_argument("--port", type=int, default=4318)
    r = sub.add_parser("report", help="explain recorded events")
    r.add_argument("events", type=Path)
    r.add_argument("--skills", nargs="+", default=[".claude/skills", "~/.claude/skills", "~/.claude/plugins/synced", "~/.claude/plugins/cache"], help="folders holding the skills")
    r.add_argument("--json", action="store_true")
    a = ap.parse_args()
    if a.cmd == "collect":
        collect(a.out, a.port)
        return 0
    events = read_events(a.events.read_text())
    acts, calls = analyze(events, load_skills([str(Path(p).expanduser()) for p in a.skills if Path(p).expanduser().exists()]))
    if a.json:
        print(json.dumps(as_dict(acts, calls), indent=2))
    else:
        print(show(acts, calls))
    return 0


if __name__ == "__main__":
    sys.exit(main())
