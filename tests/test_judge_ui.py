"""Choosing the judge in the web UI, and the agent activity report."""
import base64
import http.server
import json
import threading
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import config
import skill_cases
from analyzers import llm_settings
from analyzers.llm_backend import OpenAICompatible
from config import settings

VERDICT = {"purpose": "counts words", "behaviour": "counts words", "mismatch": "", "harm": "none", "deception": "none",
           "evidence": [{"file": "SKILL.md", "quote": "description"}], "verdict": "benign", "confidence": 0.9, "reason": "fine"}


class Server:
    """A small OpenAI-compatible server. `refuse`: fields it answers with HTTP 400."""

    def __init__(self, key="", refuse=(), cut=False, answer=None, status=200):
        self.seen, me = [], self
        text = json.dumps(answer or VERDICT)

        class H(http.server.BaseHTTPRequestHandler):
            def send(self, code, body, kind="application/json"):
                self.send_response(code); self.send_header("Content-Type", kind); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

            def ok(self):
                got = self.headers.get("Authorization", "")
                me.seen.append((self.path, got, None))
                if key and got != f"Bearer {key}":
                    self.send(401, json.dumps({"error": f"bad key {got[7:]}"}).encode())
                    return False
                return True

            def do_GET(self):
                if self.ok():
                    self.send(200, b'{"data":[{"id":"qwen4"},{"id":"other"}]}')

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if not self.ok():
                    return
                me.seen[-1] = (*me.seen[-1][:2], body)
                if status != 200:
                    return self.send(status, b"down")
                if bad := [f for f in refuse if f in body]:
                    return self.send(400, f"unknown field {bad[0]}".encode())
                ev = [{"choices": [{"delta": {"reasoning_content": "hm"}}]}, *({"choices": [{"delta": {"content": c}}]} for c in (text[:20], text[20:]))]
                if not cut:
                    ev += [{"choices": [{"delta": {}, "finish_reason": "stop"}]}, {"choices": [], "usage": {"prompt_tokens": 7, "completion_tokens": 5}}]
                self.send(200, "".join(f"data: {json.dumps(e)}\n\n" for e in ev).encode() + (b"" if cut else b"data: [DONE]\n\n"), "text/event-stream")

            def log_message(self, *a): pass
        self.http = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.http.server_port
        threading.Thread(target=self.http.serve_forever, daemon=True).start()


@pytest.fixture
def clients(tmp_path, monkeypatch):
    """The owner and somebody else, both logged in."""
    monkeypatch.setenv("AASA_RESULTS_DIR", str(tmp_path))
    monkeypatch.setattr(settings, "auth_enabled", True)
    monkeypatch.setattr(settings, "secret_key", "k" * 64)
    monkeypatch.setattr(settings, "auth_db_path", str(tmp_path / "users.db"))
    for k in llm_settings.FIELDS:
        monkeypatch.setattr(settings, k, getattr(settings, k))
    from api.routes import scanner
    from main import app
    with TestClient(app) as a, TestClient(app) as b:
        for c, n in ((a, "a"), (b, "b")):
            assert c.post("/auth/register", json={"email": f"{n}@example.com", "password": "correct-horse-1"}).status_code == 200
        yield a, b
    monkeypatch.undo()
    scanner.llm_judge.configure()


def choose(c, s, **kw):
    return c.put("/api/v1/llm", json={"address": "127.0.0.1", "port": s.port, "model": "qwen4", **kw})


@pytest.mark.parametrize("address,port,want", [
    ("spark", 4000, "http://spark:4000/v1"), ("spark:8000", 4000, "http://spark:8000/v1"), ("100.1.2.3", None, "http://100.1.2.3/v1"),
    ("https://llm.example.com/v1/", None, "https://llm.example.com/v1"), ("http://h:1/openai/v1/chat/completions", 4000, "http://h:1/openai/v1"),
    ("fd7a::1", 4000, "http://[fd7a::1]:4000/v1"), ("http://[::1]:4000", None, "http://[::1]:4000/v1")])
def test_server_address(address, port, want):
    assert llm_settings.base_url(address, port) == want


@pytest.mark.parametrize("address", ["", "file:///etc/passwd", "http://u:p@h", "http://h/?a=b", "a b", "http://"])
def test_bad_server_address(address):
    with pytest.raises(ValueError):
        llm_settings.base_url(address, 4000)


def test_owner_connects_saves_and_tests(clients, tmp_path):
    owner, _ = clients
    s = Server(key="sk-secret-1")
    where = {"address": "127.0.0.1", "port": s.port}
    assert "asks for an API key" in owner.post("/api/v1/llm/models", json=where).json()["detail"]
    assert owner.post("/api/v1/llm/models", json={**where, "api_key": "sk-secret-1"}).json()["models"] == ["other", "qwen4"]
    r = choose(owner, s, api_key="sk-secret-1", thinking=True)
    assert r.json()["model"] == "qwen4" and r.json()["key_set"] and r.json()["chosen_in"] == "web UI" and "sk-secret" not in r.text
    assert owner.get("/api/v1/health").json()["llm_judge_available"]
    assert owner.post("/api/v1/llm/test").json()["verdict"] == "benign"
    body = s.seen[-1][2]
    assert body["stream"] and body["chat_template_kwargs"] == {"enable_thinking": True} and body["max_tokens"] >= 16000 and body["model"] == "qwen4"
    f = tmp_path / ".llm_settings"
    assert f.stat().st_mode & 0o077 == 0
    for path in (".llm_settings", "%2ellm_settings", "../.llm_settings"):
        assert "sk-secret" not in owner.get(f"/api/v1/results/{path}").text
    settings.llm_base_url = ""
    llm_settings.load()                             # a restart
    assert settings.llm_base_url.endswith(f":{s.port}/v1") and settings.llm_api_key == "sk-secret-1"
    assert owner.delete("/api/v1/llm").json()["chosen_in"] == "environment" and not f.exists()


def test_key_does_not_follow_to_another_server(clients):
    owner, _ = clients
    one, two = Server(key="sk-secret-1"), Server()
    choose(owner, one, api_key="sk-secret-1")
    assert choose(owner, one).json()["key_set"]      # same server keeps it
    owner.post("/api/v1/llm/models", json={"address": "127.0.0.1", "port": two.port})
    assert not choose(owner, two).json()["key_set"]
    owner.post("/api/v1/llm/test")
    assert two.seen and not any(auth for _, auth, _ in two.seen)


def test_others_cannot_change_the_judge_or_users(clients):
    owner, other = clients
    s = Server()
    assert choose(other, s).status_code == 403
    assert other.post("/api/v1/llm/models", json={"address": "127.0.0.1", "port": s.port}).status_code == 403
    assert other.delete("/api/v1/llm").status_code == 403 and other.post("/api/v1/llm/test").status_code == 403
    assert other.get("/api/v1/llm").json()["may_change"] is False and not s.seen
    me = owner.get("/auth/me").json()["id"]
    assert other.delete(f"/auth/users/{me}").status_code == 403      # would make them the owner
    assert owner.get("/auth/users").json()["total"] == 2


def test_no_change_without_login(monkeypatch):
    monkeypatch.setattr(settings, "auth_enabled", False)
    from main import app
    with TestClient(app) as c:
        assert choose(c, Server()).status_code == 403


def ask(s, **kw):
    import asyncio
    c = OpenAICompatible(f"http://127.0.0.1:{s.port}/v1", "sk-secret-1", thinking=False, **kw)
    return asyncio.run(c.messages.create(model="m", max_tokens=9, messages=[{"role": "user", "content": "u"}], schema={"type": "object"}))


def test_streamed_answer_and_usage():
    r = ask(Server())
    assert json.loads(r.content[0].text) == VERDICT and (r.usage.input_tokens, r.usage.output_tokens) == (7, 5)


def test_server_that_does_not_know_our_fields():
    s = Server(refuse=("chat_template_kwargs", "response_format", "stream_options"))
    assert json.loads(ask(s).content[0].text) == VERDICT and len(s.seen) == 4


def test_cut_connection_is_an_error_not_an_answer():
    with pytest.raises(RuntimeError, match="ended before"):
        ask(Server(cut=True))


def test_key_is_not_repeated_in_errors():
    with pytest.raises(RuntimeError) as e:
        ask(Server(key="another"))
    assert "sk-secret" not in str(e.value) and "401" in str(e.value)


def test_failed_judge_is_reported(clients):
    from test_app import finish
    owner, _ = clients
    choose(owner, Server(status=500))
    z = skill_cases.make_zip(skill_cases.ATTACKS["dropper"][0])
    d = finish(owner, owner.post("/api/v1/scan/upload?filename=x.skill&enable_llm_judge=true", content=z).json()["scan_id"])
    assert any(f["rule_id"] == "NOT-INSPECTED" and "LLM judge" in f["title"] and "500" in f["description"] for f in d["findings"])
    assert d["skills"][0]["verdict"] == "malicious" and d["progress"] == "1 of 1 skills judged"


def test_missing_judge_is_reported(clients, monkeypatch):
    from api.routes import scanner
    from test_app import finish
    monkeypatch.setattr(scanner.llm_judge, "client", None)
    z = skill_cases.make_zip(skill_cases.ATTACKS["dropper"][0])
    d = finish(clients[0], clients[0].post("/api/v1/scan/upload?filename=x.skill&enable_llm_judge=true", content=z).json()["scan_id"])
    assert any("no LLM server is configured" in f["description"] for f in d["findings"])


def test_verdicts_stay_apart(clients):
    """A judge that is talked round must not clear what the rules found."""
    from test_app import finish
    choose(clients[0], Server())
    z = skill_cases.make_zip(skill_cases.ATTACKS["dropper"][0])
    k = finish(clients[0], clients[0].post("/api/v1/scan/upload?filename=x.skill&enable_llm_judge=true", content=z).json()["scan_id"])["skills"][0]
    assert k["verdict"] == "malicious" and k["judge"]["verdict"] == "benign" and k["judge"]["model"] == "qwen4"


def test_empty_variables_mean_not_set(monkeypatch):
    for n in ("BASE_URL", "THINKING", "MAX_SKILLS"):
        monkeypatch.setenv(f"AASA_LLM_{n}", "")
    c = config.Settings(_env_file=None)
    assert c.llm_thinking is None and c.llm_max_skills == 20


def test_own_model_has_no_price():
    from usage_tracker import _get_pricing
    assert _get_pricing("qwen4-35b-a3b")["input"] == 0 and _get_pricing("claude-new")["input"] > 0


# ── Agent activity ────────────────────────────────────────────────────

REC = Path(__file__).parent / "fixtures" / "otel"


@pytest.fixture
def plain(monkeypatch):
    monkeypatch.setattr(settings, "auth_enabled", False)
    from main import app
    with TestClient(app) as c:
        yield c


@pytest.mark.parametrize("modified,want", [(1_700_000_000, ["matched", "active only"]), (4_000_000_000, ["unknown", "unknown"])])
def test_trace_in_the_ui(plain, modified, want):
    """Same levels as on the command line; files changed after the recording cannot be compared."""
    from test_trace import STATUS
    body = {"events": (REC / "unrelated_read.jsonl").read_text(),
            "skills": [{"path": "skills/mock-status/SKILL.md", "modified": modified, "b64": base64.b64encode(STATUS.encode()).decode()}]}
    d = plain.post("/api/v1/trace", json=body).json()
    assert [c["level"] for c in d["calls"]] == want and d["activations"][0]["skill"] == "mock-status"


@pytest.mark.parametrize("body", [b"", b"[]", b'{"events": ""}', b'{"events": "x", "skills": 5}', b'{"events": "x", "skills": [{"path": "a"}]}'])
def test_trace_rejects_nonsense(plain, body):
    assert plain.post("/api/v1/trace", content=body).status_code == 422
