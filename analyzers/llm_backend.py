"""Talks to any OpenAI-compatible server (LiteLLM, vLLM, Ollama) in the shape the judge expects."""

from __future__ import annotations

import json
import re
from types import SimpleNamespace

import httpx


class OpenAICompatible:
    """Stands in for the Anthropic client: `client.messages.create(...)`.

    Answers are streamed. A reasoning model can think for minutes, and a silent
    connection that long gets cut by proxies, VPNs and NAT.
    """

    supports_schema = True

    def __init__(self, base_url: str, api_key: str = "", timeout: float = 600, thinking: bool | None = None, min_tokens: int = 0):
        self.url = base_url.rstrip("/") + "/chat/completions"
        self.key = api_key
        self.headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        self.timeout, self.thinking, self.min_tokens = timeout, thinking, min_tokens
        self.messages = self

    def _safe(self, text: str) -> str:
        """Servers like to repeat (part of) the key in their errors."""
        if self.key:
            text = text.replace(self.key, "[key]")
        return re.sub(r"\bsk-[\w.*-]+", "[key]", text)

    async def create(self, model: str, max_tokens: int, messages: list[dict], system: str = "", schema: dict | None = None, **extra):
        body = {"model": model, "max_tokens": max(max_tokens, self.min_tokens), "temperature": 0, "stream": True, "stream_options": {"include_usage": True},
                "messages": ([{"role": "system", "content": system}] if system else []) + messages, **extra}
        if self.thinking is not None:
            body["chat_template_kwargs"] = {"enable_thinking": self.thinking}
        if schema:
            body["response_format"] = {"type": "json_schema", "json_schema": {"name": "result", "schema": schema}}
        # Not every server knows these. The judge checks the answer itself, so it can do without.
        optional = [k for k in ("chat_template_kwargs", "response_format", "stream_options") if k in body]
        while True:
            try:
                return await self._send(body)
            except _Refused as e:
                named = [k for k in optional if k in str(e)] or optional
                if e.status not in (400, 422) or not named:
                    raise RuntimeError(str(e)) from None
                optional.remove(named[0])
                del body[named[0]]

    async def _send(self, body: dict):
        text, finish, usage, cut = [], None, {}, False
        async with httpx.AsyncClient(timeout=httpx.Timeout(self.timeout, connect=15), headers=self.headers) as c:
            async with c.stream("POST", self.url, json=body) as r:
                if r.status_code != 200:
                    raw = (await r.aread()).decode("utf-8", "replace")
                    raise _Refused(r.status_code, self._safe(f"LLM server answered HTTP {r.status_code}: {raw[:300]}"))
                if "event-stream" not in r.headers.get("content-type", ""):
                    chunks = [json.loads(await r.aread())]
                else:
                    chunks, cut = _events(r), True
                async for d in _aiter(chunks):
                    if d.get("error"):
                        raise RuntimeError(self._safe(f"LLM server failed: {str(d['error'])[:300]}"))
                    usage = d.get("usage") or usage
                    for ch in (d.get("choices") or [])[:1]:
                        text.append((ch.get("delta") or ch.get("message") or {}).get("content") or "")
                        finish = ch.get("finish_reason") or finish
        if cut and finish is None:
            raise RuntimeError("the connection to the LLM server ended before the answer did")
        answer = re.sub(r"^.*?</think>", "", "".join(text), flags=re.S).strip()
        if not answer:
            raise RuntimeError(f"LLM server returned no answer (finish reason: {finish})")
        return SimpleNamespace(content=[SimpleNamespace(text=answer)], stop_reason=finish,
                               usage=SimpleNamespace(input_tokens=usage.get("prompt_tokens") or 0, output_tokens=usage.get("completion_tokens") or 0))


class _Refused(RuntimeError):
    def __init__(self, status: int, text: str):
        super().__init__(text)
        self.status = status


async def _events(r):
    async for line in r.aiter_lines():
        if line.startswith("data:"):
            data = line[5:].strip()
            if data == "[DONE]":
                return
            yield json.loads(data)


async def _aiter(x):
    if isinstance(x, list):
        for i in x:
            yield i
    else:
        async for i in x:
            yield i
