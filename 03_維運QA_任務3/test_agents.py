"""AI agent API 與 MCP server：權限範圍、只能申請撤銷、人工核准、通知、拒收完整金鑰。"""
import asyncio
import io
import json
import os
import shutil
import urllib.error
from urllib.parse import urlsplit

import pytest

import flags
import mcp_server
from mcp.server.mcpserver.exceptions import ToolError
from agents import looks_like_secret, parse_agent_tokens, post_webhook
from app import create_app
from test_leakguard import login

HERE = os.path.dirname(__file__)
DUET = "duet-test-token"          # 測試用假 token，只在測試裡使用
OPS = "ops-test-token"


@pytest.fixture
def sent():
    return []


@pytest.fixture
def app(tmp_path, monkeypatch, sent):
    path = tmp_path / "flags.json"
    shutil.copy(os.path.join(HERE, "flags.json"), path)
    monkeypatch.setattr(flags, "FLAGS_PATH", str(path))
    return create_app(secret_key="test-only-key", database_path=tmp_path / "agents.sqlite3",
                      agent_tokens=f"duet-bot:{DUET},ops-agent:{OPS}",
                      notify_hook=lambda url, payload: sent.append(payload))


def agent(app, token=DUET):
    c = app.test_client()
    h = {"Authorization": f"Bearer {token}"}
    return c, h


def report(app, token=DUET, **overrides):
    c, h = agent(app, token)
    body = {"repo": "team/api", "type": "cloud admin key", "severity": "high",
            "location": "deploy/mcp.json:12", "last4": "ab12", **overrides}
    return c.post("/api/agent/leaks", json=body, headers=h)


def request_revoke(app, alert_id, token=DUET, reason="key found in a public MCP config"):
    c, h = agent(app, token)
    return c.post(f"/api/agent/alerts/{alert_id}/revoke-requests", json={"reason": reason}, headers=h)


def decide(app, user, request_id, action="approve", csrf=True):
    c, token = login(app, user)
    data = {"csrf": token} if csrf else {}
    return c.post(f"/revoke-requests/{request_id}/{action}", data=data)


# ---------- 身分與範圍 ----------
@pytest.mark.parametrize("header", [None, "Bearer wrong-token", f"Token {DUET}", "Bearer "])
def test_agent_api_requires_valid_token(app, header):
    c = app.test_client()
    headers = {"Authorization": header} if header else {}
    assert c.get("/api/agent/alerts", headers=headers).status_code == 401


def test_agent_sees_only_its_repos(app):
    c, h = agent(app)
    ids = {a["id"] for a in c.get("/api/agent/alerts", headers=h).get_json()}
    assert ids == {1, 2, 3}
    c, h = agent(app, OPS)
    assert {a["id"] for a in c.get("/api/agent/alerts", headers=h).get_json()} == {1, 2, 3, 4, 5}


def test_out_of_scope_alert_looks_missing_and_is_audited(app):
    c, h = agent(app)
    assert c.get("/api/agent/alerts/4", headers=h).status_code == 404
    assert request_revoke(app, 4).status_code == 404
    assert any(e["action"] == "agent_denied" and e["user"] == "agent:duet-bot" for e in app.store.get_audit())


def test_get_alert_includes_checklist(app):
    c, h = agent(app)
    body = c.get("/api/agent/alerts/1", headers=h).get_json()
    assert body["alert"]["id"] == 1 and len(body["rotation_checklist"]) == 5


def test_session_login_is_not_an_agent_token(app):
    c, _ = login(app, "alice")
    assert c.get("/api/agent/alerts").status_code == 401


def test_tokens_are_stored_hashed_and_unknown_agents_ignored():
    hashed = parse_agent_tokens(f"duet-bot:{DUET},evil:abc,broken")
    assert set(hashed) == {"duet-bot"} and DUET not in hashed.values()


# ---------- 回報外洩 ----------
def test_agent_reports_leak_and_owner_is_notified(app, sent):
    r = report(app)
    assert r.status_code == 201
    alert = r.get_json()["alert"]
    assert alert["source"] == "agent:duet-bot" and alert["hint"] == "…ab12" and alert["status"] == "open"
    inbox = app.store.get_notifications("bob")
    assert inbox and inbox[0]["kind"] == "leak_reported" and inbox[0]["alert_id"] == alert["id"]
    assert app.store.get_notifications("chen") == []
    assert sent and sent[-1]["kind"] == "leak_reported" and sent[-1]["recipients"] == ["bob"]
    assert any(e["action"] == "leak_reported" for e in app.store.get_audit())


@pytest.mark.parametrize("field,value", [
    ("location", "AKIA" + "ABCDEFGHIJKLMNOP"),
    ("location", "token=" + "x" * 40),
    ("type", "ghp_" + "a" * 36),
    ("location", "-----BEGIN RSA PRIVATE KEY-----"),
])
def test_report_rejects_full_secrets(app, field, value):
    assert report(app, **{field: value}).status_code == 422
    assert len(app.store.get_alerts()) == 5


@pytest.mark.parametrize("overrides", [
    {"severity": "critical"}, {"last4": "abcde"}, {"last4": "ab!2"}, {"type": ""},
    {"secret": "anything"}, {"location": "x" * 201}, {"repo": 123},
])
def test_report_rejects_bad_input(app, overrides):
    assert report(app, **overrides).status_code == 400


def test_report_outside_scope_is_forbidden(app):
    assert report(app, repo="team/web").status_code == 403


def test_normal_paths_are_not_mistaken_for_secrets():
    assert not looks_like_secret("services/payments/config/production.yaml:120")
    assert not looks_like_secret(".claude/settings.local.json:4")


# ---------- 申請撤銷與人工核准 ----------
def test_agent_can_only_request_revoke(app, sent):
    r = request_revoke(app, 1)
    assert r.status_code == 202
    req = r.get_json()["request"]
    assert req["status"] == "pending"
    assert app.store.get_alert(1)["status"] == "open"          # 尚未撤銷
    assert app.store.get_notifications("bob")[0]["kind"] == "revoke_requested"
    assert sent[-1]["request"] == req["id"]
    assert request_revoke(app, 1).status_code == 409           # 同一則不能重複申請


def test_owner_approves_and_alert_is_revoked(app):
    req_id = request_revoke(app, 1).get_json()["request"]["id"]
    r = decide(app, "bob", req_id)
    assert r.status_code == 200 and len(r.get_json()["checklist"]) == 5
    assert app.store.get_alert(1)["status"] == "revoked"
    revoke = [e for e in app.store.get_audit() if e["action"] == "revoke"][-1]
    assert revoke["user"] == "bob" and revoke["requested_by"] == "agent:duet-bot"
    c, h = agent(app)
    assert c.get(f"/api/agent/revoke-requests/{req_id}", headers=h).get_json()["request"]["status"] == "approved"
    assert decide(app, "bob", req_id).status_code == 409       # 不能核准兩次
    assert request_revoke(app, 1).status_code == 409           # 已撤銷的不能再申請


def test_owner_rejects_and_alert_stays_open(app):
    req_id = request_revoke(app, 2).get_json()["request"]["id"]
    assert decide(app, "bob", req_id, "reject").status_code == 200
    assert app.store.get_alert(2)["status"] == "open"
    assert app.store.get_request(req_id)["status"] == "rejected"
    assert app.store.get_notifications("bob")[0]["kind"] == "revoke_rejected"


@pytest.mark.parametrize("user,expected", [("chen", 403), ("dana", 403)])
def test_only_the_repo_owner_or_admin_can_decide(app, user, expected):
    req_id = request_revoke(app, 1).get_json()["request"]["id"]
    assert decide(app, user, req_id).status_code == expected
    assert app.store.get_alert(1)["status"] == "open"


def test_admin_can_approve(app):
    req_id = request_revoke(app, 1).get_json()["request"]["id"]
    assert decide(app, "alice", req_id).status_code == 200


def test_decision_needs_csrf_and_flag(app):
    req_id = request_revoke(app, 1).get_json()["request"]["id"]
    assert decide(app, "bob", req_id, csrf=False).status_code == 403
    flags.set_flag("one_click_revoke", enabled=False)
    assert decide(app, "bob", req_id).status_code == 404
    assert app.store.get_alert(1)["status"] == "open"


def test_agent_cannot_read_other_agents_requests(app):
    req_id = request_revoke(app, 1).get_json()["request"]["id"]
    c, h = agent(app, OPS)
    assert c.get(f"/api/agent/revoke-requests/{req_id}", headers=h).status_code == 404


def test_owner_page_shows_notifications_and_pending_requests(app):
    report(app)
    request_revoke(app, 1)
    c, _ = login(app, "bob")
    html = c.get("/alerts").get_data(as_text=True)
    assert "待核准的撤銷申請" in html and "duet-bot" in html and "核准並撤銷" in html
    assert c.get("/api/inbox").get_json()[0]["kind"] == "revoke_requested"
    c, _ = login(app, "chen")
    assert "待核准的撤銷申請" not in c.get("/alerts").get_data(as_text=True)


def test_requests_survive_restart(app):
    req_id = request_revoke(app, 1).get_json()["request"]["id"]
    restarted = create_app(secret_key="restart", database_path=app.store.path, agent_tokens="")
    assert restarted.store.get_request(req_id)["status"] == "pending"


def test_webhook_only_https():
    assert post_webhook("http://example.test/hook", {"text": "x"}) is False
    assert post_webhook(None, {"text": "x"}) is False


# ---------- MCP server（經過真正的 HTTP 包裝） ----------
@pytest.fixture
def mcp(app, monkeypatch):
    client = app.test_client()

    def fake_urlopen(req, timeout):
        url = urlsplit(req.full_url)
        r = client.open(url.path, method=req.get_method(), data=req.data, headers=dict(req.header_items()))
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
    monkeypatch.setenv("LEAKGUARD_URL", "http://leakguard.test")

    def call(tool, args):
        try:
            res = asyncio.run(mcp_server.server.call_tool(tool, args))
        except ToolError as e:          # MCP 協定層會把它轉成給 agent 看的錯誤結果
            return True, str(e)
        items = [json.loads(c.text) for c in res.content]   # list 結果每個元素一個 content
        return False, items if tool == "list_alerts" else items[0]
    return call


def test_mcp_lists_the_tools():
    names = {t.name for t in asyncio.run(mcp_server.server.list_tools())}
    assert names == {"list_alerts", "get_alert", "report_leak", "request_revoke", "get_revoke_request",
                     "list_services", "call_service", "get_proxy_request", "review_approvals",
                     "list_key_names", "propose_service", "get_service_proposal"}


def test_mcp_end_to_end_request_then_owner_approves(app, mcp):
    err, alerts = mcp("list_alerts", {})
    assert not err and {a["id"] for a in alerts} == {1, 2, 3}
    err, body = mcp("request_revoke", {"alert_id": 1, "reason": "leaked in MCP config"})
    assert not err and body["request"]["status"] == "pending"
    assert decide(app, "bob", body["request"]["id"]).status_code == 200
    err, status = mcp("get_revoke_request", {"request_id": body["request"]["id"]})
    assert status["request"]["status"] == "approved"


def test_mcp_reports_errors_in_plain_words(app, mcp):
    err, text = mcp("report_leak", {"repo": "team/api", "type": "key", "severity": "high",
                                    "location": "AKIA" + "ABCDEFGHIJKLMNOP"})
    assert err and "last 4 characters" in text
    err, text = mcp("get_alert", {"alert_id": 4})
    assert err and "404" in text


def test_mcp_needs_a_token(monkeypatch):
    monkeypatch.delenv("LEAKGUARD_AGENT_TOKEN", raising=False)
    with pytest.raises(ToolError, match="LEAKGUARD_AGENT_TOKEN"):
        asyncio.run(mcp_server.server.call_tool("list_alerts", {}))
