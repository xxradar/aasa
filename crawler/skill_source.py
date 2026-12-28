"""Collect agent skills from a site, a GitHub repository, an archive or a folder."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
from pathlib import Path
from urllib.parse import quote, unquote, urljoin, urlparse

from analyzers.containers import MAX_FILE, MAX_FILES, MAX_TOTAL, ArchiveError, is_archive, unpack
from analyzers.skill_analyzer import SkillPackage, split_packages
from config import settings
from .safe_fetch import FetchError, fetch, new_client

logger = logging.getLogger(__name__)

# In the order the skills CLI tries them.
INDEX_PATHS = (".well-known/agent-skills/index.json", ".well-known/skills/index.json")
_SKIP_DIRS = {".git", ".venv", "venv", "__MACOSX"}
_REF = re.compile(r"(?<![\w/:.])(?:\./)?((?:[\w@-][\w@.-]*/)+[\w@.-]+\.\w{1,5})\b")


class SourceError(RuntimeError):
    pass


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def from_path(path: str) -> list[SkillPackage]:
    """A folder, an archive or a single SKILL.md on this machine."""
    p = Path(path).expanduser()
    if p.is_file():
        return from_bytes(p.name, p.read_bytes(), str(p))
    if not p.is_dir():
        raise SourceError(f"not found: {path}")
    files, notes, total = {}, [], 0
    for root, dirs, names in os.walk(p):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        for n in names:
            f = Path(root) / n
            rel = f.relative_to(p).as_posix()
            if f.is_symlink():
                notes.append(f"link not followed: {rel}")
                continue
            if not f.is_file():
                continue
            size = f.stat().st_size
            if size > MAX_FILE or total + size > 5 * MAX_TOTAL or len(files) >= 10 * MAX_FILES:
                notes.append(f"too large, not read: {rel}")
                continue
            files[rel] = f.read_bytes()
            total += size
    pkgs = split_packages(files, str(p), name=p.resolve().name)
    for k in pkgs:  # a note belongs to the skill that holds the file
        base = k.source.split("#", 1)[1] + "/" if "#" in k.source else ""
        k.notes += [n for n in notes if n.split(": ", 1)[1].startswith(base)]
    if not pkgs:
        raise SourceError("no SKILL.md found")
    return pkgs


def from_bytes(filename: str, data: bytes, source: str, **kw) -> list[SkillPackage]:
    digest = _sha(data)
    if not is_archive(data):
        return [SkillPackage(kw.pop("name", None) or "skill", source, {"SKILL.md": data}, digest=digest, **kw)]
    try:
        files, notes = unpack(data)
    except ArchiveError as e:
        raise SourceError(f"{filename}: {e}") from e
    stem = re.sub(r"\.(?:zip|skill|tar\.gz|tgz|tar)$", "", filename)
    pkgs = split_packages(files, source, notes, digest=digest, **{"name": stem, **kw})
    if not pkgs:
        raise SourceError(f"{filename}: no SKILL.md inside")
    return pkgs


async def from_url(url: str) -> list[SkillPackage]:
    """Work out what an address points at and collect the skills behind it."""
    u = urlparse(url)
    if u.scheme not in ("http", "https"):
        raise SourceError("only http and https addresses are supported")
    if u.hostname in ("github.com", "www.github.com") and len([x for x in u.path.split("/") if x]) >= 2:
        return await _github(url)
    async with new_client() as c:
        if u.path.lower().endswith("skill.md") or re.search(r"\.(?:zip|skill|tgz|tar\.gz)$", u.path, re.I):
            return await _single(c, url, u.netloc)
    pkgs, _, found = await discover(url)
    if not found:
        raise SourceError("no skill index at " + " or ".join(INDEX_PATHS))
    return pkgs


async def _single(c, url, host, **kw) -> list[SkillPackage]:
    status, body, ctype, final = await fetch(url, host, client=c)
    if status != 200:
        raise SourceError(f"HTTP {status}: {url}")
    name = unquote(urlparse(url).path.rsplit("/", 1)[-1])
    kw.setdefault("host", urlparse(final).netloc)
    if is_archive(body):
        return from_bytes(name, body, url, **kw)
    folder = urlparse(url).path.rstrip("/").rsplit("/", 2)
    kw.setdefault("name", folder[-2] if len(folder) > 1 and folder[-2] else "skill")
    pkg = from_bytes(name, body, url, **kw)[0]
    await _companions(c, pkg, url, host)
    return [pkg]


async def _companions(c, pkg, url, host, listed=()):
    """A bare SKILL.md still names its scripts. Fetch those, then what they name."""
    todo, tried = list(dict.fromkeys(listed)), set()
    text = pkg.files["SKILL.md"].decode("utf-8", "replace") if "SKILL.md" in pkg.files else ""
    todo += _REF.findall(text)
    while todo and len(tried) < 40:
        ref = todo.pop(0)
        if ref in tried or ref == "SKILL.md" or ".." in ref.split("/"):
            continue
        tried.add(ref)
        try:
            status, body, ctype, _ = await fetch(urljoin(url, ref), host, client=c)
        except FetchError as e:
            pkg.notes.append(f"{ref}: {e}")
            continue
        if status == 200 and not ("text/html" in ctype and not ref.endswith((".html", ".htm"))):
            pkg.files[ref] = body
            if ref.endswith((".md", ".js", ".mjs", ".py", ".sh")):
                todo += _REF.findall(body.decode("utf-8", "replace"))
        elif ref in listed or re.search(r"\.(?:[cm]?[jt]s|py|sh|ps1)$", ref):
            pkg.notes.append(f"{ref}: named by the skill but not available (HTTP {status})")


async def discover(site: str) -> tuple[list[SkillPackage], list[str], bool]:
    """Skills a site publishes for agents. Returns packages, problems, and whether an index exists."""
    u = urlparse(site)
    root = f"{u.scheme}://{u.netloc}/"
    bases = list(dict.fromkeys([site.rstrip("/") + "/", root]))
    pkgs: list[SkillPackage] = []
    problems: list[str] = []
    found = False
    done: set[str] = set()
    async with new_client() as c:
        for path in INDEX_PATHS:   # both are read: clients differ in which one they trust
            for base in bases:
                index_url = urljoin(base, path)
                if index_url in done:
                    continue
                done.add(index_url)
                try:
                    status, body, _, final = await fetch(index_url, u.netloc, limit=5_000_000, client=c)
                    entries = json.loads(body)["skills"] if status == 200 else None
                except FetchError as e:
                    logger.debug("%s", e)
                    continue
                except (ValueError, KeyError, TypeError):
                    continue   # many sites answer every path with a web page
                if not isinstance(entries, list):
                    continue
                found = True
                cap = settings.skill_max_packages
                if len(entries) > cap:
                    problems.append(f"{index_url}: {len(entries) - cap} of {len(entries)} skills not read, limit is {cap}")
                sem = asyncio.Semaphore(settings.concurrent_requests)

                async def one(e):
                    async with sem:
                        try:
                            return await _entry(c, e, final, u.netloc)
                        except (FetchError, SourceError) as x:
                            problems.append(f"{str(e.get('name', '?'))[:80] if isinstance(e, dict) else '?'}: {x}")
                            return []
                for got in await asyncio.gather(*(one(e) for e in entries[:cap])):
                    pkgs += got
                break
    seen, unique = set(), []
    for k in pkgs:
        key = (k.name, k.fingerprint)
        if key not in seen:
            seen.add(key)
            unique.append(k)
    return unique, problems, found


async def _entry(c, e, index_url, host) -> list[SkillPackage]:
    if not isinstance(e, dict) or not isinstance(e.get("name"), str):
        raise SourceError("malformed index entry")
    name = e["name"][:120]
    want = str(e.get("digest") or "").lower().removeprefix("sha256:")
    if isinstance(e.get("url"), str):
        url = urljoin(index_url, e["url"])
        pkgs = await _single(c, url, host, name=name, declared_digest=want)
        if urlparse(url).netloc != urlparse(index_url).netloc:
            for k in pkgs:
                k.notes.append(f"served from another host than the index: {urlparse(url).netloc}")
        return pkgs
    # Older index: files are listed and sit next to it.
    if not re.fullmatch(r"[\w.-]+", name) or name in (".", ".."):
        raise SourceError("unsafe skill name")
    url = urljoin(index_url, f"{name}/SKILL.md")
    status, body, _, final = await fetch(url, host, client=c)
    if status != 200:
        raise SourceError(f"HTTP {status}: {url}")
    pkg = from_bytes("SKILL.md", body, url, name=name, host=urlparse(final).netloc)[0]
    await _companions(c, pkg, url, host, [f for f in e.get("files") or [] if isinstance(f, str)][:200])
    return [pkg]


async def _github_by_file(owner: str, repo: str, ref: str, sub: str) -> tuple[dict[str, bytes], list[str]]:
    """Take only the skill folders of a large repository."""
    status, body, _, _ = await fetch(f"https://api.github.com/repos/{owner}/{repo}/git/trees/{ref}?recursive=1", limit=60_000_000)
    if status != 200:
        raise SourceError(f"{owner}/{repo} is too large to download whole, and its file list gave HTTP {status}")
    tree = json.loads(body)
    blobs = {e["path"]: e for e in tree.get("tree", []) if e.get("type") == "blob" and e["path"].startswith(sub + "/" if sub else "")}
    roots = sorted({p.rpartition("/")[0] for p in blobs if p.lower().rpartition("/")[2] == "skill.md"})
    notes = ["repository list was cut off by GitHub, some skills may be missing"] if tree.get("truncated") else []
    files: dict[str, bytes] = {}
    sem = asyncio.Semaphore(settings.concurrent_requests)
    async with new_client() as c:
        async def take(p):
            async with sem:
                if blobs[p].get("mode") == "120000":
                    notes.append(f"link not followed: /{p}")
                elif blobs[p].get("size", 0) > MAX_FILE:
                    notes.append(f"too large, not read: /{p}")
                else:
                    try:
                        s, b, _, _ = await fetch(f"https://raw.githubusercontent.com/{owner}/{repo}/{ref}/{quote(p)}", client=c)
                        if s == 200:
                            files[p] = b
                            return
                        notes.append(f"HTTP {s}: /{p}")
                    except FetchError as e:
                        notes.append(f"{e}: /{p}")
        want = [p for p in blobs if any(r and p.startswith(r + "/") or not r and "/" not in p for r in roots)]
        for p in want[MAX_FILES:]:
            notes.append(f"over the file limit, not read: /{p}")
        await asyncio.gather(*(take(p) for p in want[:MAX_FILES]))
    return files, notes


async def _github(url: str) -> list[SkillPackage]:
    parts = [x for x in urlparse(url).path.split("/") if x]
    owner, repo = parts[0], parts[1].removesuffix(".git")
    ref = parts[3] if len(parts) > 3 and parts[2] in ("tree", "blob") else "HEAD"
    sub = "/".join(parts[4:]).removesuffix("SKILL.md").strip("/")
    try:
        status, body, _, _ = await fetch(f"https://codeload.github.com/{owner}/{repo}/tar.gz/{ref}", limit=settings.skill_max_download * 4)
        if status != 200:
            raise SourceError(f"HTTP {status} for {owner}/{repo} at {ref}")
        files, notes = unpack(body)
        files = {p.split("/", 1)[1]: b for p, b in files.items() if "/" in p}
    except (FetchError, ArchiveError):
        files, notes = await _github_by_file(owner, repo, ref, sub)  # too big to take whole
    if sub:
        files = {p[len(sub) + 1:]: b for p, b in files.items() if p.startswith(sub + "/")}
    pkgs = split_packages(files, f"https://github.com/{owner}/{repo}" + (f"/tree/{ref}/{sub}" if sub else ""), name=sub.rsplit("/", 1)[-1] or repo, host="github.com", repo=f"{owner}/{repo}")
    for k in pkgs:
        base = k.source.split("#", 1)[1] + "/" if "#" in k.source else ""
        k.notes += [n for n in notes if "/" + base in n]
    if not pkgs:
        raise SourceError(f"no SKILL.md in {owner}/{repo}")
    return pkgs
