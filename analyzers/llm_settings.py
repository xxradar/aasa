"""Which LLM server judges, chosen in the web UI. Without a choice the environment decides.

The choice is kept in the results directory. The API key in it is never sent back
to a browser, and is dropped when the server address changes.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from config import settings

logger = logging.getLogger(__name__)

FIELDS = ("llm_base_url", "llm_api_key", "llm_model", "llm_thinking")
KINDS = {"litellm": 4000, "vllm": 8000, "ollama": 11434, "other": None}
_env = {k: getattr(settings, k) for k in FIELDS}


def _file() -> Path:
    # No .json suffix: files with one can be fetched through /results.
    return Path(os.environ.get("AASA_RESULTS_DIR", "/app/results")) / ".llm_settings"


def base_url(address: str, port: int | None = None) -> str:
    """'spark', 'spark:4000', 'http://spark:4000/v1' and an address plus port all become a base URL."""
    a = address.strip()
    try:
        if ":" in a and "[" not in a and ipaddress.ip_address(a).version == 6:
            a = f"[{a}]"
    except ValueError:
        pass
    if "://" not in a:
        a = "http://" + a
    u = urlsplit(a)
    if u.scheme not in ("http", "https") or not u.hostname or re.search(r"[\s<>\"'\\]", a):
        raise ValueError("Give an address such as spark or https://llm.example.com")
    if u.username or u.password or u.query or u.fragment:
        raise ValueError("The address must not hold a password, a query or a fragment")
    host = f"[{u.hostname}]" if ":" in u.hostname else u.hostname
    p = u.port or port                         # a port typed in the address wins
    path = u.path.rstrip("/").removesuffix("/chat/completions") or "/v1"
    return f"{u.scheme}://{host}{f':{p}' if p else ''}{path}"


def load() -> None:
    """Apply the stored choice at start."""
    try:
        d = json.loads(_file().read_text())
    except FileNotFoundError:
        return
    except (OSError, ValueError) as e:
        logger.warning("Stored LLM settings ignored: %s", e)
        return
    for k in FIELDS:
        if k in d:
            setattr(settings, k, d[k])


def store(url: str, model: str, thinking: bool | None, api_key: str | None) -> None:
    """api_key None keeps the stored key, but only for the same server."""
    if api_key is None:
        api_key = key_for(url)
    values = {"llm_base_url": url, "llm_api_key": api_key, "llm_model": model, "llm_thinking": thinking}
    f = _file()
    f.parent.mkdir(parents=True, exist_ok=True)
    tmp = f.with_name(f.name + ".tmp")
    tmp.unlink(missing_ok=True)
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as h:
        json.dump(values, h)
    tmp.replace(f)
    for k, v in values.items():
        setattr(settings, k, v)


def reset() -> None:
    _file().unlink(missing_ok=True)
    for k, v in _env.items():
        setattr(settings, k, v)


def key_for(url: str) -> str:
    return settings.llm_api_key if url == settings.llm_base_url else ""


def view() -> dict:
    """What the browser may see."""
    url = settings.llm_base_url
    u = urlsplit(url)
    return {
        "provider": "openai-compatible" if url else "anthropic",
        "server": url, "port": u.port if url else None, "model": settings.llm_model, "thinking": settings.llm_thinking,
        "key_set": bool(settings.llm_api_key if url else settings.anthropic_api_key),
        "configured": bool(url or settings.anthropic_api_key), "enabled": settings.llm_judge_enabled,
        "chosen_in": "web UI" if _file().exists() else "environment", "max_skills": settings.llm_max_skills,
    }


async def models(url: str, api_key: str) -> list[str]:
    """Model names the server offers. Raises RuntimeError with a message fit for the UI."""
    try:
        async with httpx.AsyncClient(timeout=10, headers={"Authorization": f"Bearer {api_key}"} if api_key else {}) as c:
            r = await c.get(url + "/models")
    except httpx.HTTPError as e:
        raise RuntimeError(f"No connection to {url} ({type(e).__name__})") from e
    if r.status_code in (401, 403):
        raise RuntimeError("The server refuses this API key" if api_key else "The server asks for an API key")
    if r.status_code != 200:
        raise RuntimeError(f"The server answered HTTP {r.status_code} on {url}/models")
    try:
        return sorted({str(m["id"]) for m in r.json()["data"]})[:500]
    except (ValueError, KeyError, TypeError) as e:
        raise RuntimeError("This is not an OpenAI-compatible server") from e
