"""Duet connector（HTTP＋OAuth）：用真的 HTTP 連線跑完整流程。

LeakGuard（Flask）與 connector（uvicorn）都在本機起真的 server；
OAuth 註冊、授權頁輸入密碼、換 token、MCP 工具呼叫、Duet 確認視窗都走真的 HTTP。
"""
import asyncio
import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import httpx2
import pytest
import uvicorn
from mcp import types
from mcp.client.client import Client
from mcp.client.streamable_http import streamable_http_client
from werkzeug.serving import make_server

import flags
import mcp_http
from app import create_app

HERE = os.path.dirname(__file__)
PASSWORD = "connector-test-password"   # 測試用的假密碼
AGENT, OWNER = "duet-test-token", "bob-owner-test-token"
REDIRECT = "http://127.0.0.1:1/callback"
SECRETS = {}


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


opener = urllib.request.build_opener(NoRedirect)


def http(method, url, data=None, form=False, headers=None):
    body = None
    headers = dict(headers or {})
    if data is not None:
        body = (urllib.parse.urlencode(data) if form else json.dumps(data)).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded" if form else "application/json"
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with opener.open(req, timeout=10) as r:
            return r.status, dict(r.headers), r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode()


@pytest.fixture
def servers(tmp_path, monkeypatch):
    path = tmp_path / "flags.json"
    shutil.copy(os.path.join(HERE, "flags.json"), path)
    monkeypatch.setattr(flags, "FLAGS_PATH", str(path))
    calls = []

    def upstream(method, url, headers, data):
        calls.append(method + " " + url)
        return 200, "application/json", b'{"ok": true}'

    lg = create_app(secret_key="test-only-key", database_path=tmp_path / "http.sqlite3",
                    agent_tokens=f"duet-bot:{AGENT}", notify_hook=lambda u, p: None,
                    service_keys={"demo-api": "demo-key-for-tests"}, forwarder=upstream, owner_tokens=f"bob:{OWNER}")
    lg_port, mcp_port = free_port(), free_port()
    flask_server = make_server("127.0.0.1", lg_port, lg, threaded=True)
    threading.Thread(target=flask_server.serve_forever, daemon=True).start()
    monkeypatch.setenv("LEAKGUARD_URL", f"http://127.0.0.1:{lg_port}")
    monkeypatch.setenv("LEAKGUARD_AGENT_TOKEN", AGENT)
    monkeypatch.setenv("LEAKGUARD_OWNER_TOKEN", OWNER)

    base = f"http://127.0.0.1:{mcp_port}"
    app, oauth = mcp_http.build_app(public_url=base, password=PASSWORD)
    uv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=mcp_port, log_level="warning"))
    threading.Thread(target=uv.run, daemon=True).start()
    for _ in range(100):
        if uv.started:
            break
        time.sleep(0.05)
    yield {"base": base, "lg": lg, "oauth": oauth, "calls": calls}
    uv.should_exit = True
    flask_server.shutdown()


def start_login(base):
    """模擬 Claude：自動註冊、帶 PKCE 打開授權頁。回傳 (client_id, verifier, 授權頁網址)。"""
    status, _, body = http("POST", f"{base}/register", {
        "redirect_uris": [REDIRECT], "client_name": "Claude",
        "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"]})
    assert status == 201, body
    client = json.loads(body)
    SECRETS[client["client_id"]] = client["client_secret"]
    client_id = client["client_id"]
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    q = urllib.parse.urlencode({"response_type": "code", "client_id": client_id, "redirect_uri": REDIRECT,
                                "code_challenge": challenge, "code_challenge_method": "S256",
                                "state": "xyz", "scope": "leakguard"})
    status, headers, _ = http("GET", f"{base}/authorize?{q}")
    assert status == 302 and headers["location"].startswith(f"{base}/connect?login=")
    return client_id, verifier, headers["location"]


def submit(base, page_url, password, action="allow"):
    login_id = urllib.parse.parse_qs(urllib.parse.urlsplit(page_url).query)["login"][0]
    return http("POST", f"{base}/connect", {"login": login_id, "password": password, "action": action}, form=True)


def connect(base):
    client_id, verifier, page_url = start_login(base)
    status, page_headers, page = http("GET", page_url)
    assert status == 200 and "Claude 想要連接 LeakGuard" in page
    status, headers, _ = submit(base, page_url, PASSWORD)
    assert status == 302
    back = urllib.parse.parse_qs(urllib.parse.urlsplit(headers["location"]).query)
    assert back["state"] == ["xyz"]
    status, _, body = http("POST", f"{base}/token", {
        "grant_type": "authorization_code", "code": back["code"][0], "redirect_uri": REDIRECT,
        "client_id": client_id, "client_secret": SECRETS[client_id], "code_verifier": verifier}, form=True)
    assert status == 200, body
    return json.loads(body), client_id


def run(base, token, name, args, answers=None, mode="auto"):
    prompts = []

    async def on_elicit(ctx, params):
        prompts.append(params.message)
        action, content = answers.pop(0)
        return types.ElicitResult(action=action, content=content)

    async def go():
        http_client = httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}, timeout=20)
        kw = {"elicitation_callback": on_elicit} if answers is not None else {}
        async with http_client:
            async with Client(streamable_http_client(f"{base}/mcp", http_client=http_client), mode=mode, **kw) as c:
                if name is None:
                    return [t.name for t in (await c.list_tools()).tools]
                res = await c.call_tool(name, args)
                items = [json.loads(block.text) for block in res.content]
                return items if len(items) != 1 or name.startswith("list_") else items[0]
    return asyncio.run(go()), prompts


# ---------- OAuth ----------
def test_discovery_metadata(servers):
    base = servers["base"]
    status, _, body = http("GET", f"{base}/.well-known/oauth-authorization-server")
    meta = json.loads(body)
    assert status == 200 and meta["authorization_endpoint"] == f"{base}/authorize"
    assert meta["registration_endpoint"] == f"{base}/register"
    status, _, body = http("GET", f"{base}/.well-known/oauth-protected-resource/mcp")
    assert status == 200 and json.loads(body)["resource"] == f"{base}/mcp"


def test_mcp_needs_a_token(servers):
    status, headers, _ = http("POST", f"{servers['base']}/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                              headers={"Accept": "application/json, text/event-stream"})
    assert status == 401 and "resource_metadata" in headers.get("www-authenticate", "")
    status, _, _ = http("POST", f"{servers['base']}/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                        headers={"Authorization": "Bearer made-up", "Accept": "application/json, text/event-stream"})
    assert status == 401


def test_wrong_password_and_lockout(servers):
    base = servers["base"]
    _, _, page_url = start_login(base)
    status, _, body = submit(base, page_url, "wrong-password")
    assert status == 200 and "密碼不對" in body
    for _ in range(mcp_http.MAX_TRIES - 1):
        status, headers, _ = submit(base, page_url, "wrong-password")
    assert status == 302 and "error=access_denied" in headers["location"]
    assert http("GET", page_url)[0] == 400                        # 這個授權頁作廢了


def test_user_can_deny_the_connection(servers):
    base = servers["base"]
    _, _, page_url = start_login(base)
    status, headers, _ = submit(base, page_url, "", action="deny")
    assert status == 302 and "error=access_denied" in headers["location"]


def test_code_works_once_and_refresh_rotates(servers):
    base = servers["base"]
    token, client_id = connect(base)
    status, _, body = http("POST", f"{base}/token", {"grant_type": "refresh_token", "client_id": client_id,
                                                    "client_secret": SECRETS[client_id],
                                                    "refresh_token": token["refresh_token"]}, form=True)
    assert status == 200 and json.loads(body)["access_token"] != token["access_token"]
    status, _, _ = http("POST", f"{base}/token", {"grant_type": "refresh_token", "client_id": client_id,
                                                 "client_secret": SECRETS[client_id],
                                                 "refresh_token": token["refresh_token"]}, form=True)
    assert status == 400                                          # 舊的 refresh token 不能再用


def test_short_password_is_refused():
    with pytest.raises(SystemExit):
        mcp_http.build_app(public_url="http://127.0.0.1:9", password="short")


# ---------- MCP over HTTP ----------
def test_tools_over_http(servers):
    token, _ = connect(servers["base"])
    names, _ = run(servers["base"], token["access_token"], None, {})
    assert {"call_service", "request_revoke", "review_approvals"} <= set(names)
    alerts, _ = run(servers["base"], token["access_token"], "list_alerts", {})
    assert {a["id"] for a in alerts} == {1, 2, 3}


@pytest.mark.parametrize("mode", ["auto", "legacy"])   # 新版協定（需要輸入）與舊版協定（server 主動發問）
def test_duet_prompt_over_http(servers, mode):
    token, _ = connect(servers["base"])
    out, prompts = run(servers["base"], token["access_token"], "call_service",
                       {"service": "demo-api", "method": "POST", "path": "/v1/payments/refunds",
                        "reason": "refund order 42"}, [("accept", {"decision": "approve"})], mode=mode)
    assert out.get("decision") == "approve", out
    assert len(servers["calls"]) == 1
    assert "refund order 42" in prompts[0]
    assert "（在 Duet 中）核准" in servers["lg"].store.get_notifications("bob")[0]["message"]


@pytest.mark.parametrize("mode", ["auto", "legacy"])
def test_duet_reject_over_http(servers, mode):
    token, _ = connect(servers["base"])
    out, _ = run(servers["base"], token["access_token"], "request_revoke",
                 {"alert_id": 1, "reason": "found in MCP config"}, [("accept", {"decision": "reject"})], mode=mode)
    assert out["decision"] == "reject" and servers["lg"].store.get_alert(1)["status"] == "open"


def test_revoked_token_stops_working(servers):
    base = servers["base"]
    token, client_id = connect(base)
    status, _, body = http("POST", f"{base}/revoke", {"token": token["access_token"], "client_id": client_id,
                                                      "client_secret": SECRETS[client_id]}, form=True)
    assert status == 200, body
    status, _, _ = http("POST", f"{base}/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                        headers={"Authorization": f"Bearer {token['access_token']}",
                                 "Accept": "application/json, text/event-stream"})
    assert status == 401


def test_page_escapes_client_name(servers):
    base = servers["base"]
    status, _, body = http("POST", f"{base}/register", {
        "redirect_uris": [REDIRECT], "client_name": "<script>x</script>", "token_endpoint_auth_method": "none"})
    client_id = json.loads(body)["client_id"]
    q = urllib.parse.urlencode({"response_type": "code", "client_id": client_id, "redirect_uri": REDIRECT,
                                "code_challenge": "a" * 43, "code_challenge_method": "S256", "state": "s"})
    _, headers, _ = http("GET", f"{base}/authorize?{q}")
    _, _, page = http("GET", headers["location"])
    assert "<script>x</script>" not in page and re.search(r"&lt;script&gt;", page)


@pytest.mark.parametrize("mode", ["auto", "legacy"])
def test_review_approvals_over_http(servers, mode):
    lg = servers["lg"]
    c = lg.test_client()
    h = {"Authorization": f"Bearer {AGENT}"}
    c.post("/api/agent/alerts/2/revoke-requests", json={"reason": "rotate"}, headers=h)
    c.post("/api/agent/proxy", json={"service": "demo-api", "method": "POST", "path": "/v1/payments/refunds",
                                     "reason": "refund order 42"}, headers=h)
    token, _ = connect(servers["base"])
    out, prompts = run(servers["base"], token["access_token"], "review_approvals", {},
                       [("accept", {"decision": "reject"}), ("accept", {"decision": "approve"})], mode=mode)
    assert out["pending"] == 2 and sorted(r["decision"] for r in out["results"]) == ["approve", "reject"]
    assert len(prompts) == 2 and len(servers["calls"]) + (lg.store.get_alert(2)["status"] == "revoked") == 1


def test_no_prompt_support_over_http(servers):
    token, _ = connect(servers["base"])
    out, _ = run(servers["base"], token["access_token"], "call_service",
                 {"service": "demo-api", "method": "POST", "path": "/v1/payments/refunds", "reason": "x"})
    assert out["decided"] is False and servers["calls"] == []
