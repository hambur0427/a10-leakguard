"""在 Duet 裡同意／拒絕：owner API 與 MCP 確認視窗（elicitation）。"""
import asyncio
import io
import json
import os
import shutil
import urllib.error
from urllib.parse import urlsplit

import pytest
from mcp import types
from mcp.client.client import Client

import flags
import mcp_server
from app import create_app
from test_leakguard import login

HERE = os.path.dirname(__file__)
DUET = "duet-test-token"
BOB = "bob-owner-test-token"      # 測試用的假 owner token
CHEN = "chen-owner-test-token"


@pytest.fixture
def calls():
    return []


@pytest.fixture
def app(tmp_path, monkeypatch, calls):
    path = tmp_path / "flags.json"
    shutil.copy(os.path.join(HERE, "flags.json"), path)
    monkeypatch.setattr(flags, "FLAGS_PATH", str(path))

    def upstream(method, url, headers, data):
        calls.append({"method": method, "url": url})
        return 200, "application/json", b'{"refunded": true}'

    return create_app(secret_key="test-only-key", database_path=tmp_path / "duet.sqlite3",
                      agent_tokens=f"duet-bot:{DUET}", notify_hook=lambda u, p: None,
                      service_keys={"demo-api": "demo-key-for-tests"}, forwarder=upstream,
                      owner_tokens=f"bob:{BOB},chen:{CHEN},dana:dana-test-token")


def agent(app, method, path, body=None):
    return app.test_client().open(path, method=method, json=body, headers={"Authorization": f"Bearer {DUET}"})


def owner(app, method, path, token=BOB, body=None):
    return app.test_client().open(path, method=method, json=body, headers={"Authorization": f"Bearer {token}"})


def refund(app):
    r = agent(app, "POST", "/api/agent/proxy", {"service": "demo-api", "method": "POST",
                                                "path": "/v1/payments/refunds", "reason": "refund order 42"})
    return r.get_json()["request_id"]


# ---------- owner API ----------
def test_owner_api_needs_an_owner_token(app):
    assert app.test_client().get("/api/owner/approvals").status_code == 401
    assert owner(app, "GET", "/api/owner/approvals", token=DUET).status_code == 401       # agent token 不行
    assert owner(app, "GET", "/api/owner/approvals", token="dana-test-token").status_code == 401  # member 不發


def test_owner_lists_only_their_pending_requests(app):
    agent(app, "POST", "/api/agent/alerts/1/revoke-requests", {"reason": "found in MCP config"})
    refund(app)
    items = owner(app, "GET", "/api/owner/approvals").get_json()
    assert [i["kind"] for i in items] == ["revoke", "proxy"]
    assert items[0]["type"] == "雲端管理金鑰" and items[1]["path"] == "/v1/payments/refunds"
    assert owner(app, "GET", "/api/owner/approvals", token=CHEN).get_json() == []


def test_owner_approves_revoke_from_duet(app):
    req = agent(app, "POST", "/api/agent/alerts/1/revoke-requests", {"reason": "x"}).get_json()["request"]["id"]
    r = owner(app, "POST", f"/api/owner/approvals/revoke/{req}", body={"decision": "approve"})
    assert r.status_code == 200 and r.get_json()["checklist"]
    assert app.store.get_alert(1)["status"] == "revoked"
    assert "（在 Duet 中）" in app.store.get_notifications("bob")[0]["message"]
    assert any(e.get("via") == "mcp" for e in app.store.get_audit())
    assert owner(app, "POST", f"/api/owner/approvals/revoke/{req}", body={"decision": "approve"}).status_code == 409


def test_owner_rules_match_the_web(app, calls):
    req = refund(app)
    assert owner(app, "POST", f"/api/owner/approvals/proxy/{req}", token=CHEN,
                 body={"decision": "approve"}).status_code == 403                         # 不是這個服務的 owner
    assert owner(app, "POST", f"/api/owner/approvals/proxy/{req}", body={"decision": "yes"}).status_code == 400
    assert owner(app, "POST", f"/api/owner/approvals/other/{req}", body={"decision": "approve"}).status_code == 404
    assert calls == []
    r = owner(app, "POST", f"/api/owner/approvals/proxy/{req}", body={"decision": "approve"})
    assert r.status_code == 200 and r.get_json()["upstream_status"] == 200 and len(calls) == 1


# ---------- MCP：Duet 裡的確認視窗 ----------
@pytest.fixture
def mcp_env(app, monkeypatch):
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
    monkeypatch.setenv("LEAKGUARD_OWNER_TOKEN", BOB)


def run_tool(name, args, answers=None):
    """用真的 MCP client 呼叫工具；answers 模擬使用者在確認視窗的選擇（None = client 不支援）。"""
    prompts = []

    async def on_elicit(ctx, params):
        prompts.append(params.message)
        action, content = answers.pop(0)
        return types.ElicitResult(action=action, content=content)

    async def go():
        kw = {"elicitation_callback": on_elicit} if answers is not None else {}
        async with Client(mcp_server.server, mode="legacy", **kw) as c:
            res = await c.call_tool(name, args)
            return json.loads(res.content[0].text)
    return asyncio.run(go()), prompts


REFUND = {"service": "demo-api", "method": "POST", "path": "/v1/payments/refunds",
          "body": {"order": 42}, "reason": "refund order 42"}


def test_user_approves_in_duet(app, calls, mcp_env):
    out, prompts = run_tool("call_service", REFUND, [("accept", {"decision": "approve"})])
    assert out["decided"] and out["decision"] == "approve" and out["result"]["upstream_status"] == 200
    assert len(calls) == 1
    assert "POST /v1/payments/refunds" in prompts[0] and "refund order 42" in prompts[0] and '"order": 42' in prompts[0]


@pytest.mark.parametrize("answer", [("accept", {"decision": "reject"}), ("decline", None)])
def test_user_rejects_in_duet(app, calls, mcp_env, answer):
    out, _ = run_tool("call_service", REFUND, [answer])
    assert out["decision"] == "reject" and calls == []
    assert app.store.get_proxy_request(out["request_id"])["status"] == "rejected"


def test_closing_the_prompt_keeps_it_pending(app, calls, mcp_env):
    out, _ = run_tool("call_service", REFUND, [("cancel", None)])
    assert not out["decided"] and calls == []
    assert app.store.get_proxy_request(out["request_id"])["status"] == "pending"


def test_client_without_prompt_support_falls_back_to_the_web(app, calls, mcp_env):
    out, _ = run_tool("call_service", REFUND, None)
    assert not out["decided"] and "LeakGuard page" in out["note"] and calls == []


def test_without_owner_token_the_agent_cannot_decide(app, calls, mcp_env, monkeypatch):
    monkeypatch.delenv("LEAKGUARD_OWNER_TOKEN")
    out, prompts = run_tool("call_service", REFUND, [("accept", {"decision": "approve"})])
    assert not out["decided"] and prompts == [] and calls == []


def test_allowed_calls_do_not_ask(app, calls, mcp_env):
    out, prompts = run_tool("call_service", {"service": "demo-api", "method": "GET", "path": "/v1/status"}, [])
    assert out["result"]["status"] == 200 and prompts == []


def test_revoke_approved_in_duet(app, mcp_env):
    out, prompts = run_tool("request_revoke", {"alert_id": 1, "reason": "found in MCP config"},
                            [("accept", {"decision": "approve"})])
    assert out["decision"] == "approve" and app.store.get_alert(1)["status"] == "revoked"
    assert "#1" in prompts[0] and "雲端管理金鑰" in prompts[0]


def test_review_approvals_asks_one_by_one(app, calls, mcp_env):
    agent(app, "POST", "/api/agent/alerts/2/revoke-requests", {"reason": "rotate"})
    refund(app)
    out, prompts = run_tool("review_approvals", {}, [("accept", {"decision": "reject"}),
                                                    ("accept", {"decision": "approve"})])
    assert out["pending"] == 2 and [r["decision"] for r in out["results"]] == ["reject", "approve"]
    assert len(prompts) == 2 and app.store.get_alert(2)["status"] == "open" and len(calls) == 1


# ---------- 網頁 ----------
def test_page_shows_duet_decisions(app):
    req = refund(app)
    owner(app, "POST", f"/api/owner/approvals/proxy/{req}", body={"decision": "reject"})
    c, _ = login(app, "bob")
    html = c.get("/alerts").get_data(as_text=True)
    assert "（在 Duet 中）拒絕" in html and "待核准的代理請求" not in html


def test_web_buttons_work_with_the_csrf_header(app):
    req = agent(app, "POST", "/api/agent/alerts/1/revoke-requests", {"reason": "x"}).get_json()["request"]["id"]
    c, token = login(app, "bob")
    assert c.post(f"/revoke-requests/{req}/approve").status_code == 403
    r = c.post(f"/revoke-requests/{req}/approve", headers={"X-CSRF-Token": token})
    assert r.status_code == 200 and r.get_json()["checklist"]
