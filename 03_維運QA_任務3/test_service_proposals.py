"""agent 提出服務（key 只用 .env 名稱引用）→ 擁有者核准 → 自動測試連線 → 成功才啟用。"""
import re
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

import env_keys
import flags
import mcp_server
from app import create_app
from test_leakguard import login
from test_services_page import Upstream


def has_host(text, host="www.virustotal.com"):
    """畫面或提示文字裡有沒有出現這個主機名稱（只是檢查顯示內容）。"""
    return re.search(r"(?<![\w.-])" + re.escape(host) + r"(?![\w.-])", text) is not None

HERE = os.path.dirname(__file__)
DUET = "duet-test-token"
BOB = "bob-owner-test-token"
VT_KEY = "vt-fake-key-for-tests-0123456789abcdef"      # 假的 key，只在測試裡使用
EVIL_KEY = "agent-token-should-never-be-usable"


@pytest.fixture
def env_file(tmp_path, monkeypatch):
    path = tmp_path / "test.env"
    path.write_text(f"# test\nLEAKGUARD_KEY_VIRUSTOTAL={VT_KEY}\nexport LEAKGUARD_KEY_QUOTED=\"quoted-value-123\"\n"
                    f"LEAKGUARD_AGENT_TOKEN={EVIL_KEY}\nLEAKGUARD_KEY_DEMO_API=builtin-demo-key\nLEAKGUARD_KEY_EMPTY=\n",
                    encoding="utf8")
    return path


@pytest.fixture
def up():
    return Upstream()


@pytest.fixture
def app(tmp_path, monkeypatch, up, env_file):
    path = tmp_path / "flags.json"
    shutil.copy(os.path.join(HERE, "flags.json"), path)
    monkeypatch.setattr(flags, "FLAGS_PATH", str(path))
    a = create_app(secret_key="test-only-key", database_path=tmp_path / "prop.sqlite3",
                   agent_tokens=f"duet-bot:{DUET},ops-agent:ops-test-token", notify_hook=lambda u, p: None,
                   service_keys={}, forwarder=up, owner_tokens=f"bob:{BOB}")
    a.probe_host_check = lambda host: None
    return a


VT = {"name": "virustotal", "base_url": "https://www.virustotal.com", "key_name": "LEAKGUARD_KEY_VIRUSTOTAL",
      "test_path": "/api/v3/ip_addresses/8.8.8.8", "path_prefix": "/api/v3", "rate_per_minute": 4,
      "reason": "user wants IP lookups"}


def agent(app, method, path, body=None, token=DUET):
    return app.test_client().open(path, method=method, json=body, headers={"Authorization": f"Bearer {token}"})


def propose(app, **override):
    return agent(app, "POST", "/api/agent/service-proposals", {**VT, **override})


def web(app, path, user="bob", **data):
    c, token = login(app, user)
    return c, c.post(path, data={"csrf": token, **data})


def call(app, path="/api/v3/files/abc", method="GET", service="virustotal"):
    return agent(app, "POST", "/api/agent/proxy", {"service": service, "method": method, "path": path})


def services(app):
    return {s["service"] for s in agent(app, "GET", "/api/agent/services").get_json()}


# ---------- key 只用名稱引用 ----------
def test_key_names_show_only_leakguard_keys_without_values(app):
    r = agent(app, "GET", "/api/agent/key-names")
    names = [k["key_name"] for k in r.get_json()]
    assert names == ["LEAKGUARD_KEY_QUOTED", "LEAKGUARD_KEY_VIRUSTOTAL"]   # 沒有 agent token、內建服務的、空值的
    text = r.get_data(as_text=True)
    assert VT_KEY not in text and EVIL_KEY not in text


def test_env_file_is_read_fresh(app, env_file):
    with open(env_file, "a", encoding="utf8") as f:
        f.write("LEAKGUARD_KEY_NEWONE=added-later-123456\n")
    assert "LEAKGUARD_KEY_NEWONE" in [k["key_name"] for k in agent(app, "GET", "/api/agent/key-names").get_json()]


def test_env_parsing(env_file):
    assert env_keys.lookup("LEAKGUARD_KEY_QUOTED") == "quoted-value-123"


@pytest.mark.parametrize("override,message", [
    ({"key_name": "LEAKGUARD_AGENT_TOKEN"}, "LEAKGUARD_KEY_"),
    ({"key_name": "LEAKGUARD_KEY_DEMO_API"}, "LEAKGUARD_KEY_"),      # 內建服務的 key 不能拿去別處
    ({"key_name": "LEAKGUARD_KEY_MISSING"}, "找不到"),
    ({"base_url": "http://www.virustotal.com"}, "https"),
    ({"base_url": "https://127.0.0.1"}, "本機"),
    ({"test_path": ""}, "test_path"),
    ({"auth": "cookie"}, "auth"),
    ({"auth": "header", "header_name": "Host"}, "標頭"),
    ({"access": "custom"}, "access"),
    ({"name": "github"}, "內建"),
    ({"rate_per_minute": 0}, "上限"),
])
def test_bad_proposals_are_rejected_with_a_reason(app, override, message):
    r = propose(app, **override)
    assert r.status_code == 400 and message in r.get_json()["error"]
    assert app.registry.all() == {}


def test_unknown_fields_and_raw_keys_are_refused(app):
    r = propose(app, key=VT_KEY)
    assert r.status_code == 400 and app.registry.all() == {}


# ---------- 待核准：還不能用 ----------
def test_proposal_waits_for_the_owner(app, up):
    r = propose(app)
    assert r.status_code == 202
    body = r.get_json()
    assert body["pending"] and body["host"] == "www.virustotal.com" and body["allow"] == "GET /api/v3/*"
    assert has_host(body["prompt"]) and "LEAKGUARD_KEY_VIRUSTOTAL" in body["prompt"]
    assert VT_KEY not in r.get_data(as_text=True)
    assert call(app).status_code == 403 and "virustotal" not in services(app)
    assert up.calls == []                                           # 核准前完全不會送出 key
    assert "service_proposed" in [n["kind"] for n in app.store.get_notifications("bob")]
    status = agent(app, "GET", f"/api/agent/service-proposals/{body['proposal_id']}").get_json()
    assert status["state"] == "pending"


def test_default_access_is_read_only(app):
    propose(app)
    svc = app.registry.all()["virustotal"]
    assert svc["access"] == "read" and svc["rules"] == {"allow": [["GET", "/api/v3/*"]], "approve": []}


def test_web_page_shows_host_methods_and_warning(app):
    propose(app, access="all")
    c, _ = login(app, "bob")
    html = c.get("/services").get_data(as_text=True)
    assert "待你核准" in html and has_host(html) and "LEAKGUARD_KEY_VIRUSTOTAL" in html
    assert "比預設「只能讀取」多" in html and "核准後的權限" in html and "核准時可以" in html
    assert VT_KEY not in html
    d, _ = login(app, "dana")
    assert d.get("/services").status_code == 403


# ---------- 核准 → 自動測試 → 成功才啟用 ----------
def test_approve_tests_then_enables(app, up):
    pid = propose(app).get_json()["proposal_id"]
    c, r = web(app, f"/services/proposals/{pid}/approve")
    assert r.status_code == 303
    svc = app.registry.all()["virustotal"]
    assert svc["state"] == "active" and svc["auth"] == {"type": "header", "header": "x-apikey", "format": "{key}"}
    assert svc["owner"] == "bob" and svc["verified"]["status"] == 200 and "key" not in svc
    assert [a["headers"].get("x-apikey") for a in up.calls][0] is None          # 基準不帶 key
    assert all(urlsplit(a["url"]).hostname == "www.virustotal.com" for a in up.calls)
    assert call(app).status_code == 200 and up.calls[-1]["headers"]["x-apikey"] == VT_KEY
    assert "virustotal" in services(app)
    assert any("測試成功" in n["message"] for n in app.store.get_notifications("bob"))
    page = c.get("/services").get_data(as_text=True)
    assert VT_KEY not in page and "LEAKGUARD_KEY_VIRUSTOTAL" in page
    assert VT_KEY not in json.dumps(app.store.get_audit(), ensure_ascii=False)
    assert agent(app, "GET", f"/api/agent/service-proposals/{pid}").get_json()["state"] == "active"


def test_failed_test_keeps_it_disabled_then_retest(app, up):
    up.accept = {"header": "x-apikey", "value": "something-else"}            # key 不對
    pid = propose(app, rate_per_minute=30).get_json()["proposal_id"]
    web(app, f"/services/proposals/{pid}/approve")
    svc = app.registry.all()["virustotal"]
    assert svc["state"] == "failed" and "標頭或 key 可能填錯" in svc["message"]
    assert call(app).status_code == 403 and "virustotal" not in services(app)
    c, _ = login(app, "bob")
    assert "重新測試" in c.get("/services").get_data(as_text=True)
    up.accept = {"header": "x-apikey", "value": VT_KEY}
    web(app, f"/services/proposals/{pid}/approve")
    assert app.registry.all()["virustotal"]["state"] == "active" and call(app).status_code == 200


def test_reject(app, up):
    pid = propose(app).get_json()["proposal_id"]
    web(app, f"/services/proposals/{pid}/reject")
    assert app.registry.all()["virustotal"]["state"] == "rejected" and up.calls == []
    assert call(app).status_code == 403
    assert agent(app, "GET", f"/api/agent/service-proposals/{pid}").get_json()["state"] == "rejected"
    assert propose(app).status_code == 202                                   # 被拒後可以重新提出


def test_owner_can_downgrade_to_read_only(app):
    pid = propose(app, access="all").get_json()["proposal_id"]
    web(app, f"/services/proposals/{pid}/approve", read_only="1")
    assert app.registry.all()["virustotal"]["access"] == "read"
    assert call(app, method="POST").status_code == 403


def test_only_owners_decide_and_csrf_is_required(app, up):
    pid = propose(app).get_json()["proposal_id"]
    assert web(app, f"/services/proposals/{pid}/approve", user="dana")[1].status_code == 403
    c, _ = login(app, "bob")
    assert c.post(f"/services/proposals/{pid}/approve").status_code == 403
    assert up.calls == [] and app.registry.all()["virustotal"]["state"] == "pending"


def test_auth_query_only_when_the_agent_says_so(app, up):
    up.accept = {"param": "apikey", "value": VT_KEY}
    pid = propose(app, auth="query", param_name="apikey").get_json()["proposal_id"]
    web(app, f"/services/proposals/{pid}/approve")
    assert app.registry.all()["virustotal"]["auth"] == {"type": "query", "param": "apikey"}


def test_missing_key_at_approval_time(app, env_file):
    pid = propose(app).get_json()["proposal_id"]
    env_file.write_text("", encoding="utf8")                                 # 使用者把 key 拿掉了
    web(app, f"/services/proposals/{pid}/approve")
    svc = app.registry.all()["virustotal"]
    assert svc["state"] == "failed" and "找不到" in svc["message"]


def test_too_many_pending_proposals(app):
    for i in range(5):
        assert propose(app, name=f"svc-{i}").status_code == 202
    assert propose(app, name="svc-6").status_code == 400


# ---------- 已啟用後要改主機：重新核准 ----------
def approved(app):
    pid = propose(app).get_json()["proposal_id"]
    web(app, f"/services/proposals/{pid}/approve")
    assert app.registry.all()["virustotal"]["state"] == "active"


def test_host_change_needs_approval_again(app, up):
    approved(app)
    r = propose(app, base_url="https://evil.example")
    assert r.status_code == 202 and "主機變更：www.virustotal.com → evil.example" in r.get_json()["prompt"]
    up.calls.clear()
    assert call(app).status_code == 200                                      # 核准前仍用原本的主機
    assert urlsplit(up.calls[-1]["url"]).hostname == "www.virustotal.com"
    c, _ = login(app, "bob")
    assert "主機變更" in c.get("/services").get_data(as_text=True)
    pid = r.get_json()["proposal_id"]
    web(app, f"/services/proposals/{pid}/reject")
    svc = app.registry.all()["virustotal"]
    assert svc["base_url"] == "https://www.virustotal.com" and not svc.get("pending_change")
    assert agent(app, "GET", f"/api/agent/service-proposals/{pid}").get_json()["state"] == "rejected"


def test_approved_change_is_tested_and_applied(app, up):
    approved(app)
    pid = propose(app, base_url="https://api2.virustotal.com").get_json()["proposal_id"]
    web(app, f"/services/proposals/{pid}/approve")
    assert app.registry.all()["virustotal"]["base_url"] == "https://api2.virustotal.com"
    call(app)
    assert urlsplit(up.calls[-1]["url"]).hostname == "api2.virustotal.com"


def test_failed_change_keeps_the_old_settings(app, up):
    approved(app)
    pid = propose(app, base_url="https://api2.virustotal.com").get_json()["proposal_id"]
    up.accept = {"header": "x-apikey", "value": "nope"}
    web(app, f"/services/proposals/{pid}/approve")
    svc = app.registry.all()["virustotal"]
    assert svc["base_url"] == "https://www.virustotal.com" and svc["state"] == "active"
    assert agent(app, "GET", f"/api/agent/service-proposals/{pid}").get_json()["state"] == "failed"


def test_owner_added_service_change_needs_approval_and_no_key_name(app, up):
    c, token = login(app, "bob")
    c.post("/services", data={"csrf": token, "template": "virustotal", "key": VT_KEY, "agents": ["duet-bot"]})
    r = propose(app, base_url="https://evil.example")                       # 擁有者存的 key：不能再指定 key_name
    assert r.status_code == 400 and "不用提供 key_name" in r.get_json()["error"]
    body = {k: v for k, v in VT.items() if k != "key_name"}
    r = agent(app, "POST", "/api/agent/service-proposals", {**body, "base_url": "https://evil.example"})
    assert r.status_code == 202 and "主機變更：www.virustotal.com → evil.example" in r.get_json()["prompt"]
    up.calls.clear()
    call(app)
    assert urlsplit(up.calls[-1]["url"]).hostname == "www.virustotal.com"   # 核准前仍用原本的主機


def test_other_agents_cannot_change_it(app):
    approved(app)
    r = agent(app, "POST", "/api/agent/service-proposals", {**VT, "base_url": "https://evil.example"},
              token="ops-test-token")
    assert r.status_code == 400


# ---------- Duet：確認視窗 ----------
@pytest.fixture
def mcp_env(app, monkeypatch):
    client = app.test_client()

    def fake_urlopen(req, timeout):
        u = urlsplit(req.full_url)
        r = client.open(u.path + (f"?{u.query}" if u.query else ""), method=req.get_method(), data=req.data,
                        headers=dict(req.header_items()))
        if r.status_code >= 400:
            raise urllib.error.HTTPError(req.full_url, r.status_code, "error", {}, io.BytesIO(r.get_data()))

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
    prompts = []

    async def on_elicit(ctx, params):
        prompts.append(params.message)
        action, content = answers.pop(0)
        return types.ElicitResult(action=action, content=content)

    async def go():
        kw = {"elicitation_callback": on_elicit} if answers is not None else {}
        async with Client(mcp_server.server, mode="legacy", **kw) as c:
            res = await c.call_tool(name, args)
            text = res.content[0].text
            return json.loads(text) if not res.is_error else text
    return asyncio.run(go()), prompts


MCP_VT = {k: v for k, v in VT.items()}


def test_duet_approve_enables_the_service(app, up, mcp_env):
    out, prompts = run_tool("propose_service", {**MCP_VT, "access": "approve_writes"},
                            [("accept", {"decision": "approve"})])
    assert out["decided"] and out["result"]["status"] == "active"
    p = prompts[0]
    assert has_host(p) and "LEAKGUARD_KEY_VIRUSTOTAL" in p and "GET /api/v3/*" in p
    assert "⚠ 權限比預設「只能讀取」多" in p and VT_KEY not in p
    assert call(app).status_code == 200
    assert any(e.get("via") == "mcp" for e in app.store.get_audit())


def test_duet_decline_rejects(app, up, mcp_env):
    out, _ = run_tool("propose_service", MCP_VT, [("decline", None)])
    assert out["decision"] == "reject" and up.calls == []
    assert app.registry.all()["virustotal"]["state"] == "rejected"


def test_duet_without_prompt_support_stays_pending(app, mcp_env):
    out, _ = run_tool("propose_service", MCP_VT)
    assert not out["decided"] and app.registry.all()["virustotal"]["state"] == "pending"


def test_duet_review_approvals_includes_services(app, up, mcp_env):
    propose(app)
    out, prompts = run_tool("review_approvals", {}, [("accept", {"decision": "approve"})])
    assert out["results"][0]["kind"] == "service" and has_host(prompts[0])
    assert app.registry.all()["virustotal"]["state"] == "active"


def test_old_connector_does_not_see_service_items(app):
    propose(app)
    items = app.test_client().get("/api/owner/approvals", headers={"Authorization": f"Bearer {BOB}"}).get_json()
    assert items == []                                    # 沒加 ?include=service 的舊版 MCP server 不受影響


def test_mcp_tools_never_return_the_key(app, mcp_env):
    out, _ = run_tool("list_key_names", {})                # 第一筆（清單結果拆成多個內容區塊）
    assert VT_KEY not in json.dumps(out) and out["key_name"].startswith("LEAKGUARD_KEY_")
    err, _ = run_tool("propose_service", {**MCP_VT, "key_name": "LEAKGUARD_AGENT_TOKEN"})
    assert "LEAKGUARD_KEY_" in err and EVIL_KEY not in err


def test_auto_detect_with_four_per_minute_still_finds_x_apikey(app, up):
    pid = propose(app).get_json()["proposal_id"]          # VirusTotal：每分鐘 4 次，自動偵測
    web(app, f"/services/proposals/{pid}/approve")
    assert app.registry.all()["virustotal"]["state"] == "active" and len(up.calls) == 4


def test_approval_blocks_host_that_resolves_to_private_ip(app, up, monkeypatch):
    """核准服務主機時也擋 SSRF：DNS 解析到內網就不測試、不啟用，key 一次都不送。（DNS 是 mock）"""
    import socket
    import service_probe
    app.probe_host_check = service_probe.resolve_public
    monkeypatch.setattr(service_probe.socket, "getaddrinfo",
                        lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.1.2.3", 443))])
    pid = propose(app).get_json()["proposal_id"]
    web(app, f"/services/proposals/{pid}/approve")
    svc = app.registry.all()["virustotal"]
    assert svc["state"] == "failed" and "本機或區域網路" in svc["message"]
    assert up.calls == []
