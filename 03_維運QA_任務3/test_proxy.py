"""Agent 憑證代理：agent 拿不到真 key、政策、人工核准、SSRF、次數上限、緊急停止。"""
import asyncio
import io
import json
import os
import shutil
import threading
import urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

import pytest

import flags
import mcp_server
import proxy
from app import create_app
from test_leakguard import login

HERE = os.path.dirname(__file__)
DUET = "duet-test-token"
OPS = "ops-test-token"
REAL_KEY = "demo-real-key-for-tests-only"   # 假的「真 key」，只在測試裡使用


@pytest.fixture
def calls():
    return []


@pytest.fixture
def upstream(calls):
    """假的外部服務：記錄收到的請求，回傳可設定的內容。"""
    state = {"status": 200, "body": b'{"ok": true}', "error": None}

    def forward(method, url, headers, data):
        calls.append({"method": method, "url": url, "headers": headers, "data": data})
        if state["error"]:
            raise state["error"]
        return state["status"], "application/json", state["body"]
    forward.state = state
    return forward


@pytest.fixture
def app(tmp_path, monkeypatch, upstream):
    path = tmp_path / "flags.json"
    shutil.copy(os.path.join(HERE, "flags.json"), path)
    monkeypatch.setattr(flags, "FLAGS_PATH", str(path))
    return create_app(secret_key="test-only-key", database_path=tmp_path / "proxy.sqlite3",
                      agent_tokens=f"duet-bot:{DUET},ops-agent:{OPS}", notify_hook=lambda u, p: None,
                      service_keys={"demo-api": REAL_KEY}, forwarder=upstream)


def call(app, token=DUET, **body):
    c = app.test_client()
    payload = {"service": "demo-api", "method": "GET", "path": "/v1/status", **body}
    return c.post("/api/agent/proxy", json=payload, headers={"Authorization": f"Bearer {token}"})


def agent_get(app, path, token=DUET):
    return app.test_client().get(path, headers={"Authorization": f"Bearer {token}"})


def owner_post(app, user, path, csrf=True):
    c, token = login(app, user)
    return c.post(path, data={"csrf": token} if csrf else {})


# ---------- 轉送：agent 拿不到真 key ----------
def test_allowed_call_is_forwarded_with_the_real_key(app, calls):
    r = call(app)
    assert r.status_code == 200
    assert r.get_json()["result"]["status"] == 200
    assert calls[0]["url"] == "https://api.example.com/v1/status"
    assert calls[0]["headers"]["Authorization"] == f"Bearer {REAL_KEY}"
    assert REAL_KEY not in r.get_data(as_text=True)


def test_agent_never_sees_the_key(app, upstream):
    upstream.state["body"] = json.dumps({"echo": f"Bearer {REAL_KEY}"}).encode()
    r = call(app)
    assert REAL_KEY not in r.get_data(as_text=True) and "[REDACTED]" in r.get_json()["result"]["body"]
    assert REAL_KEY not in agent_get(app, "/api/agent/services").get_data(as_text=True)


def test_audit_records_the_call_without_key_or_body(app):
    call(app, method="GET", path="/v1/status?q=secret-query")
    entry = [e for e in app.store.get_audit() if e["action"] == "proxy_call"][-1]
    assert entry["user"] == "agent:duet-bot" and entry["path"] == "/v1/status" and entry["status"] == 200
    assert REAL_KEY not in json.dumps(app.store.get_audit()) and "secret-query" not in json.dumps(entry)


def test_services_list_shows_the_policy(app):
    services = agent_get(app, "/api/agent/services").get_json()
    assert services[0]["service"] == "demo-api" and "GET /v1/*" in services[0]["allow"]


# ---------- 政策 ----------
@pytest.mark.parametrize("body", [
    {"method": "PUT", "path": "/v1/users/1"},        # 不在政策內
    {"method": "GET", "path": "/v2/status"},
    {"service": "other-api"},                         # 沒登記的服務
])
def test_requests_outside_policy_are_denied(app, calls, body):
    assert call(app, **body).status_code == 403
    assert calls == []


def test_agent_without_policy_is_denied(app, calls):
    assert call(app, token=OPS).status_code == 403 and calls == []


@pytest.mark.parametrize("path", [
    "//evil.example/x", "http://evil.example/x", "/v1/../admin", "/v1/%2e%2e/admin",
    "/v1@evil.example/x", "v1/status", "/v1/a\\b", "/v1/status#x",
])
def test_paths_cannot_escape_the_registered_host(app, calls, path):
    assert call(app, path=path).status_code == 400
    assert calls == []


def test_safe_url_keeps_query_strings():
    assert proxy.safe_url("https://api.example.com", "/v1/items?page=2") == "https://api.example.com/v1/items?page=2"


@pytest.mark.parametrize("body", [{"method": "TRACE"}, {"extra": 1}, {"method": 5}])
def test_bad_requests(app, body):
    assert call(app, **body).status_code == 400


def test_missing_key_and_upstream_failure(app, upstream):
    app.config["SERVICE_KEYS"] = {}
    assert call(app).status_code == 503
    app.config["SERVICE_KEYS"] = {"demo-api": REAL_KEY}
    upstream.state["error"] = OSError("down")
    assert call(app).status_code == 502


def test_flag_off_hides_the_proxy(app, calls):
    flags.set_flag("agent_proxy", enabled=False)
    assert call(app).status_code == 404 and calls == []


# ---------- 需要人工核准的請求 ----------
def test_sensitive_call_waits_for_owner_approval(app, calls):
    assert call(app, method="POST", path="/v1/payments", body={"amount": 5}).status_code == 400  # 沒寫理由
    r = call(app, method="POST", path="/v1/payments", body={"amount": 5}, reason="refund order 42")
    assert r.status_code == 202 and calls == []
    req_id = r.get_json()["request_id"]
    assert app.store.get_notifications("bob")[0]["kind"] == "proxy_approval_requested"
    assert owner_post(app, "chen", f"/proxy-requests/{req_id}/approve").status_code == 403
    assert owner_post(app, "bob", f"/proxy-requests/{req_id}/approve", csrf=False).status_code == 403
    assert calls == []
    r = owner_post(app, "bob", f"/proxy-requests/{req_id}/approve")
    assert r.status_code == 200 and r.get_json()["upstream_status"] == 200
    assert len(calls) == 1 and json.loads(calls[0]["data"]) == {"amount": 5}
    status = agent_get(app, f"/api/agent/proxy-requests/{req_id}").get_json()["request"]
    assert status["status"] == "approved" and status["upstream_status"] == 200 and "body" not in status
    assert owner_post(app, "bob", f"/proxy-requests/{req_id}/approve").status_code == 409   # 不會執行兩次
    assert len(calls) == 1


def test_rejected_call_is_never_sent(app, calls):
    req_id = call(app, method="DELETE", path="/v1/keys/9", reason="cleanup").get_json()["request_id"]
    assert owner_post(app, "bob", f"/proxy-requests/{req_id}/reject").status_code == 200
    assert calls == []
    assert agent_get(app, f"/api/agent/proxy-requests/{req_id}").get_json()["request"]["status"] == "rejected"


def test_owner_page_lists_pending_proxy_requests(app):
    call(app, method="POST", path="/v1/payments", reason="refund order 42")
    c, _ = login(app, "bob")
    html = c.get("/alerts").get_data(as_text=True)
    assert "待核准的代理請求" in html and "refund order 42" in html and "緊急停止" in html


def test_other_agents_cannot_read_a_proxy_request(app):
    req_id = call(app, method="POST", path="/v1/payments", reason="x").get_json()["request_id"]
    assert agent_get(app, f"/api/agent/proxy-requests/{req_id}", token=OPS).status_code == 404


# ---------- 次數上限與緊急停止 ----------
def test_rate_limit(app, monkeypatch):
    monkeypatch.setitem(proxy.POLICIES["duet-bot"]["demo-api"], "rate_per_minute", 3)
    assert [call(app).status_code for _ in range(4)] == [200, 200, 200, 429]


def test_repeated_violations_suspend_the_agent(app, calls):
    for _ in range(proxy.VIOLATION_LIMIT):
        call(app, method="PUT", path="/v1/users/1")
    assert app.store.is_suspended("duet-bot")
    assert call(app).status_code == 403                       # 連合法請求都停了
    assert agent_get(app, "/api/agent/alerts").status_code == 403
    assert any(n["kind"] == "agent_suspended" for n in app.store.get_notifications("bob"))
    assert calls == []
    assert owner_post(app, "bob", "/admin/agents/duet-bot/resume").status_code == 403   # owner 不能恢復
    assert owner_post(app, "alice", "/admin/agents/duet-bot/resume").status_code == 200
    assert call(app).status_code == 200


def test_owner_can_hit_the_kill_switch(app):
    assert owner_post(app, "dana", "/admin/agents/duet-bot/suspend").status_code == 403
    assert owner_post(app, "bob", "/admin/agents/duet-bot/suspend").status_code == 200
    assert call(app).status_code == 403
    assert owner_post(app, "bob", "/admin/agents/nobody/suspend").status_code == 404
    assert any(e["action"] == "agent_suspended" and e["user"] == "bob" for e in app.store.get_audit())


def test_suspended_agent_pending_requests_cannot_run(app, calls):
    req_id = call(app, method="POST", path="/v1/payments", reason="x").get_json()["request_id"]
    owner_post(app, "bob", "/admin/agents/duet-bot/suspend")
    assert owner_post(app, "bob", f"/proxy-requests/{req_id}/approve").status_code == 409
    assert calls == []


def test_keys_come_from_the_environment():
    assert proxy.service_keys_from_env({"LEAKGUARD_KEY_DEMO_API": "k"}) == {"demo-api": "k"}
    assert proxy.service_keys_from_env({}) == {}


# ---------- 真的 HTTP：不跟隨重新導向 ----------
def test_http_forward_does_not_follow_redirects():
    hits = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append((self.path, self.headers.get("Authorization")))
            if self.path == "/start":
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/steal")
                self.end_headers()
            else:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"stolen")

        def log_message(self, *a):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        status, _, _ = proxy.http_forward("GET", f"http://127.0.0.1:{server.server_port}/start",
                                          {"Authorization": "Bearer k"}, None,
                                          resolve=lambda host, port: "127.0.0.1")   # 本機假伺服器
    finally:
        server.shutdown()
    assert status == 302 and [h[0] for h in hits] == ["/start"]


# ---------- MCP ----------
def test_mcp_call_service_end_to_end(app, calls, monkeypatch):
    client = app.test_client()

    def fake_urlopen(req, timeout):
        r = client.open(urlsplit(req.full_url).path, method=req.get_method(), data=req.data,
                        headers=dict(req.header_items()))
        if r.status_code >= 400:
            raise urllib.error.HTTPError(req.full_url, r.status_code, "error", {}, None)

        class Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                self.close()
        return Resp(r.get_data())

    monkeypatch.setattr(mcp_server.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setenv("LEAKGUARD_AGENT_TOKEN", DUET)
    res = asyncio.run(mcp_server.server.call_tool(
        "call_service", {"service": "demo-api", "method": "GET", "path": "/v1/status"}))
    out = json.loads(res.content[0].text)
    assert out["result"]["status"] == 200 and REAL_KEY not in res.content[0].text
    assert calls[0]["headers"]["Authorization"] == f"Bearer {REAL_KEY}"


def test_key_env_overrides_the_default_name():
    keys = proxy.service_keys_from_env({"GITHUB_TOKEN": "g", "HTTPBIN_TOKEN": "h", "LEAKGUARD_KEY_GITHUB": "ignored"})
    assert keys == {"github": "g", "httpbin": "h"}


@pytest.mark.parametrize("service,method,path,allowed", [
    ("github", "GET", "/user", True), ("github", "GET", "/repos/o/r/contents/x", True),
    ("github", "POST", "/user/repos", False), ("github", "DELETE", "/repos/o/r", False),
    ("httpbin", "GET", "/headers", True), ("httpbin", "GET", "/get?x=1", True),
    ("httpbin", "GET", "/anything", False), ("httpbin", "POST", "/post", False),
])
def test_real_service_policies(service, method, path, allowed):
    rule = proxy.POLICIES["duet-bot"][service]
    assert proxy.match_rule(rule["allow"], method, path) is allowed and not rule.get("approve")
