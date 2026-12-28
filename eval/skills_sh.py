#!/usr/bin/env python3
"""Measure the skill analyzer against the skills.sh catalog.

    export VERCEL_OIDC_TOKEN=...            # or keep it in <data>/.env.local
    python eval/skills_sh.py --data ~/dev/skills-study --set popular random
    python eval/skills_sh.py --data ~/dev/skills-study --set known-bad

popular    the most installed skills, to count false alarms
random     a seeded sample of the rest
known-bad  skills named in JFrog's LeaderboardCoup list, if skills.sh still has them

    python eval/skills_sh.py --data ~/dev/skills-study --source owner/repo

--source checks every listed skill of one publisher.

Files are cached compressed, so a rule change can be re-measured without asking
the API again. Skills rated malicious, the known-bad set and --source stay in
memory: they may be live malware and are never written or run.

Every publisher falls in one half, "tune" or "holdout", so rules can be
adjusted on one and judged on the other.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import os
import random
import re
import sys
import threading
import time
import urllib.error
import urllib.request
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("AASA_RESULTS_DIR", "/tmp/aasa-eval")

API = "https://skills.sh/api/v1/"
JFROG = "https://research.jfrog.com/leaderboardcoup-skills-sh-campaign-github-kit-skills.csv"
RANK = ["no findings", "incomplete", "review", "suspicious", "malicious"]


class Api:
    """Paced well below the documented 600 requests a minute."""

    def __init__(self, token: str, per_minute: int):
        self.token, self.gap, self.next, self.lock = token, 60 / per_minute, 0.0, threading.Lock()

    def get(self, path: str):
        for attempt in range(6):
            with self.lock:
                wait = self.next - time.monotonic()
                self.next = max(self.next, time.monotonic()) + self.gap
            if wait > 0:
                time.sleep(wait)
            req = urllib.request.Request(API + path, headers={"Authorization": f"Bearer {self.token}", "User-Agent": "AASA-eval/0.1"})
            try:
                with urllib.request.urlopen(req, timeout=60) as r:
                    return json.load(r)
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    return None
                if e.code in (401, 403):
                    raise SystemExit(f"HTTP {e.code}: the token was refused, run `vercel env pull` again")
                if e.code not in (429, 500, 502, 503, 504):
                    return {"error": f"HTTP {e.code}"}
                time.sleep(float(e.headers.get("Retry-After") or 5 * (attempt + 1)))
            except (urllib.error.URLError, TimeoutError, ConnectionError, ValueError):
                time.sleep(3 * (attempt + 1))
        return {"error": "gave up"}


def token(data: Path) -> str:
    if os.environ.get("VERCEL_OIDC_TOKEN"):
        return os.environ["VERCEL_OIDC_TOKEN"]
    m = re.search(r'^VERCEL_OIDC_TOKEN="?([^"\n]+)', (data / ".env.local").read_text(), re.M)
    if not m:
        raise SystemExit("no VERCEL_OIDC_TOKEN")
    return m.group(1)


def catalog(api: Api, data: Path) -> list[dict]:
    f = data / "catalog.json"
    if f.exists() and time.time() - f.stat().st_mtime < 86400:
        return json.loads(f.read_text())
    out, page = [], 0
    while True:
        d = api.get(f"skills?per_page=500&page={page}")
        out += d["data"]
        if not d["pagination"]["hasMore"]:
            break
        page += 1
    f.write_text(json.dumps(out))
    return out


def choose(name: str, cat: list[dict], n: int) -> list[dict]:
    if "/" in name:
        return [dict(c, rank=i + 1) for i, c in enumerate(cat) if c["source"].lower() == name.lower()]
    if name == "known-bad":
        with urllib.request.urlopen(urllib.request.Request(JFROG, headers={"User-Agent": "AASA-eval/0.1"}), timeout=60) as r:
            rows = [x for x in csv.DictReader(io.StringIO(r.read().decode())) if x["repo_status"] == "helper confirmed"]
        random.Random(7).shuffle(rows)
        first, rest, seen = [], [], set()
        for x in rows:  # one per repository before a second from any
            (rest if x["repo"] in seen else first).append(x)
            seen.add(x["repo"])
        return [{"id": f"{x['repo']}/{x['skill']}", "source": x["repo"], "slug": x["skill"]} for x in (first + rest)[:n]]
    cat = [dict(c, rank=i + 1) for i, c in enumerate(cat)]
    unique = [c for c in cat if not c.get("isDuplicate")]
    return unique[:n] if name == "popular" else random.Random(7).sample(unique[1000:], min(n, len(unique) - 1000))


def main() -> None:
    a = argparse.ArgumentParser()
    a.add_argument("--data", type=Path, required=True)
    a.add_argument("--set", nargs="+", choices=["popular", "random", "known-bad"], default=["popular", "random"])
    a.add_argument("--source", help="owner/repo, instead of a set")
    a.add_argument("-n", type=int, default=1000)
    a.add_argument("--per-minute", type=int, default=300)
    args = a.parse_args()
    data = args.data.expanduser()
    (data / "cache").mkdir(parents=True, exist_ok=True)

    from analyzers.skill_analyzer import SkillAnalyzer, SkillPackage
    api = Api(token(data), args.per_minute)
    cat = catalog(api, data)
    print(f"catalog: {len(cat)} skills", flush=True)

    for name in [args.source] if args.source else args.set:
        picks = choose(name, cat, args.n)
        keep = name in ("popular", "random")

        def cached(c) -> Path:
            return data / "cache" / (hashlib.sha256(c["id"].encode()).hexdigest()[:24] + ".z")

        def load(c):
            path = quote(c["id"], safe="/")
            if keep and cached(c).exists():
                return c, *json.loads(zlib.decompress(cached(c).read_bytes()))
            return c, api.get("skills/" + path), api.get("skills/audit/" + path)

        rows, started = [], time.time()
        with ThreadPoolExecutor(8) as pool, open(data / f"results-{name.replace('/', '_')}.jsonl", "w") as out:
            for i in range(0, len(picks), 100):
                loaded = list(pool.map(load, picks[i: i + 100]))
                ready, packages = [], []
                for c, d, audit in loaded:
                    files = (d or {}).get("files")
                    if not files:
                        rows.append({"id": c["id"], "verdict": None, "why": (d or {}).get("error") or ("not found" if d is None else "no snapshot")})
                        continue
                    ready.append((c, d, audit))
                    host = "github.com" if c.get("sourceType", "github") == "github" else c["source"]
                    packages.append(SkillPackage(c["slug"], c["id"], {x["path"]: (x["contents"] or "").encode("utf-8", "surrogatepass") for x in files},
                                                 host=host, repo=c["source"]))
                for (c, d, audit), r in zip(ready, SkillAnalyzer().analyze_all(packages)):
                    if keep and r.verdict == "malicious":
                        cached(c).unlink(missing_ok=True)
                    elif keep and not cached(c).exists() and not any((g or {}).get("error") for g in (d, audit)):
                        cached(c).write_bytes(zlib.compress(json.dumps([d, audit]).encode()))
                    # A match on the published list says nothing about the rules, so it is counted apart.
                    own = {f.severity.value for f in r.findings if f.rule_id != "SKL-KNOWN-BAD" and f.category.value != "not_inspected"}
                    by_rules = next((v for s, v in (("critical", "malicious"), ("high", "suspicious"), ("medium", "review")) if s in own), "no findings")
                    rows.append({
                        "id": c["id"], "rank": c.get("rank"), "installs": d.get("installs"), "files": len(packages and d["files"]),
                        "half": "tune" if hashlib.sha256(c["source"].lower().encode()).digest()[0] % 2 else "holdout",
                        "verdict": r.verdict, "by_rules": by_rules, "not_inspected": r.not_inspected[:5],
                        "findings": [[f.severity.value, f.rule_id, f.url.removeprefix(c["id"]).lstrip("/"), f.evidence[:240]] for f in r.findings],
                        "audits": {x["provider"]: [x.get("status"), x.get("riskLevel"), (x.get("summary") or "")[:200]] for x in (audit or {}).get("audits") or []},
                    })
                for r in rows[-len(loaded):]:
                    out.write(json.dumps(r) + "\n")
                out.flush()
                print(f"{name}: {min(i + 100, len(picks))}/{len(picks)} in {time.time() - started:.0f}s", flush=True)
        summary(name, rows)


def summary(name: str, rows: list[dict]) -> None:
    from collections import Counter
    seen = [r for r in rows if r["verdict"]]
    print(f"\n{name}: {len(seen)} analyzed, {len(rows) - len(seen)} without files {dict(Counter(r['why'] for r in rows if not r['verdict']))}")
    for half in ("tune", "holdout"):
        c = Counter(r["by_rules"] for r in seen if r["half"] == half)
        print(f"  {half:8}", ", ".join(f"{v} {c[v]}" for v in reversed(RANK) if c[v]))


if __name__ == "__main__":
    main()
