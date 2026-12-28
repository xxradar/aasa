"""Bounded downloads of addresses chosen by somebody else.

A skill index is written by the site being scanned, so the addresses in it must
not be able to steer this server towards internal hosts.
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import socket
from urllib.parse import urljoin, urlparse

import httpx

from config import settings


class FetchError(RuntimeError):
    pass


async def _check(url: str, trusted_host: str) -> None:
    u = urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise FetchError(f"unsupported address: {url[:120]}")
    if u.netloc.lower() == trusted_host.lower():
        return  # the person asked for this host, wherever it is
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(u.hostname, u.port or 443, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        if os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy"):
            return  # the proxy resolves and decides
        raise FetchError(f"cannot resolve {u.hostname}") from e
    for i in infos:
        if not ipaddress.ip_address(i[4][0].split("%")[0]).is_global:
            raise FetchError(f"refused: {u.hostname} is not a public address")


async def fetch(url: str, trusted_host: str = "", limit: int | None = None, client: httpx.AsyncClient | None = None) -> tuple[int, bytes, str, str]:
    """Return status, body, content type and final address. Every redirect is checked."""
    limit = limit or settings.skill_max_download
    own = client is None
    client = client or new_client()
    try:
        for _ in range(6):
            await _check(url, trusted_host)
            async with client.stream("GET", url) as r:
                if r.is_redirect:
                    url = urljoin(url, r.headers.get("location", ""))
                    continue
                body = bytearray()
                async for chunk in r.aiter_bytes():
                    body += chunk
                    if len(body) > limit:
                        raise FetchError(f"larger than {limit} bytes: {url[:120]}")
                return r.status_code, bytes(body), r.headers.get("content-type", ""), url
        raise FetchError("too many redirects")
    except httpx.HTTPError as e:
        raise FetchError(f"{type(e).__name__}: {url[:120]}") from e
    finally:
        if own:
            await client.aclose()


def new_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=settings.request_timeout, follow_redirects=False, verify=settings.skill_verify_tls,
                             headers={"User-Agent": settings.user_agent})
