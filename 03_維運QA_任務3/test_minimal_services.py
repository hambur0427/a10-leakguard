"""前端只填三樣（名稱、key、agent 權限）→「待補設定」→ agent 用 propose_service 補齊 → 擁有者核准主機 → 測試成功才啟用。"""
import re
import json
import os
from urllib.parse import urlsplit

import pytest

from test_leakguard import login
from test_service_proposals import BOB, DUET, agent, app, env_file, mcp_env, run_tool, up  # noqa: F401 - fixtures


def has_host(text, host="www.virustotal.com"):
    """畫面或提示文字裡有沒有出現這個主機名稱（只是檢查顯示內容）。"""
    return re.search(r"(?<![\w.-])" + re.escape(host) + r"(?![\w.-])", text) is not None

KEY = "owner-pasted-key-0123456789abcdef"          # 假的 key，只在測試裡使用
HERE = os.path.dirname(__file__)


def add_simple(app, user="bob", **override):
    c, token = login(app, user)
    data = {"csrf": token, "name": "virustotal", "key": KEY, "agents": ["duet-bot"], "access": "read", **override}
    return c, c.post("/services", data=data)


SETUP = {"name": "virustotal", "base_url": "https://www.virustotal.com", "test_path": "/api/v3/ip_addresses/8.8.8.8",
         "path_prefix": "/api/v3", "rate_per_minute": 4, "reason": "fill in the settings"}


def fill(app, token=DUET, **override):
    return agent(app, "POST", "/api/agent/service-proposals", {**SETUP, **override}, token=token)


def call(app, path="/api/v3/files/abc", method="GET"):
    return agent(app, "POST", "/api/agent/proxy", {"service": "virustotal", "method": method, "path": path})


def approve(app, pid, user="bob"):
    c, token = login(app, user)
    return c.post(f"/services/proposals/{pid}/approve", data={"csrf": token})


@pytest.fixture
def owner_key_ok(up):
    up.accept = {"header": "x-apikey", "value": KEY}


# ---------- 前端只填三樣 ----------
def test_simple_form_saves_a_needs_setup_service(app):
    c, r = add_simple(app)
    assert r.status_code == 303
    svc = app.registry.all()["virustotal"]
    assert svc["state"] == "needs_setup" and svc["base_url"] is None and svc["max_access"] == "read"
    assert svc["key"] == KEY and not os.path.abspath(app.registry.path).startswith(os.path.abspath(HERE))
    page = c.get("/services").get_data(as_text=True)
    assert "待補設定" in page and "••••" + KEY[-4:] in page and KEY not in page
    assert KEY not in json.dumps(app.store.get_audit(), ensure_ascii=False)


@pytest.mark.parametrize("override,message", [
    ({"name": ""}, "名稱"), ({"key": ""}, "key"), ({"agents": []}, "agent"), ({"name": "github"}, "內建"),
])
def test_simple_form_validation(app, override, message):
    _, r = add_simple(app, **override)
    assert r.status_code == 400 and message in r.get_data(as_text=True) and KEY not in r.get_data(as_text=True)


def test_advanced_still_sets_everything_up(app):
    c, token = login(app, "bob")
    r = c.post("/services", data={"csrf": token, "template": "virustotal", "key": KEY, "agents": ["duet-bot"],
                                  "access": "read"})
    assert r.status_code == 303 and app.registry.all()["virustotal"]["state"] == "active"


# ---------- agent 使用時：清楚告訴它先補設定 ----------
def test_call_service_says_to_propose_first(app, up):
    add_simple(app)
    r = call(app)
    assert r.status_code == 409 and r.get_json()["next_step"] == "propose_service"
    assert "propose_service" in r.get_json()["error"] and "omit key_name" in r.get_json()["error"]
    assert up.calls == []
    for _ in range(6):
        call(app)
    assert not app.store.is_suspended("duet-bot")                 # 不算違規


def test_list_services_shows_it_needs_setup(app):
    add_simple(app, access="approve_writes")
    items = {s["service"]: s for s in agent(app, "GET", "/api/agent/services").get_json()}
    assert items["virustotal"]["needs_setup"] and items["virustotal"]["max_access"] == "approve_writes"


def test_agents_not_chosen_get_nothing(app):
    add_simple(app)
    r = agent(app, "POST", "/api/agent/proxy", {"service": "virustotal", "method": "GET", "path": "/x"},
              token="ops-test-token")
    assert r.status_code == 403
    assert fill(app, token="ops-test-token").status_code == 400


# ---------- agent 補設定 ----------
def test_fill_in_creates_a_pending_setup_with_a_clear_prompt(app, up):
    add_simple(app)
    r = fill(app)
    assert r.status_code == 202
    prompt = r.get_json()["prompt"]
    assert "補齊設定" in prompt and has_host(prompt) and f"末 4 碼 {KEY[-4:]}" in prompt
    assert KEY not in r.get_data(as_text=True) and up.calls == []
    assert call(app).status_code == 409 and "waiting for the owner" in call(app).get_json()["error"]
    c, _ = login(app, "bob")
    page = c.get("/services").get_data(as_text=True)
    assert "補齊設定" in page and "••••" + KEY[-4:] in page and "None" not in page.split("待你核准")[1].split("服務清單")[0]


def test_key_name_is_not_needed(app):
    add_simple(app)
    r = fill(app, key_name="LEAKGUARD_KEY_VIRUSTOTAL")
    assert r.status_code == 400 and "不用提供 key_name" in r.get_json()["error"]


def test_fill_in_without_access_uses_the_owner_setting(app):
    add_simple(app, access="approve_writes")
    assert fill(app).status_code == 202                            # 沒帶 access：用擁有者設的
    assert app.registry.all()["virustotal"]["pending_change"]["access"] == "approve_writes"


def test_approve_tests_with_the_stored_key_then_enables(app, up, owner_key_ok):
    add_simple(app)
    pid = fill(app).get_json()["proposal_id"]
    assert approve(app, pid).status_code == 303
    svc = app.registry.all()["virustotal"]
    assert svc["state"] == "active" and svc["auth"]["header"] == "x-apikey" and svc["owner"] == "bob"
    assert svc["max_access"] == "read" and svc["key"] == KEY
    r = call(app)
    assert r.status_code == 200 and up.calls[-1]["headers"]["x-apikey"] == KEY and KEY not in r.get_data(as_text=True)
    assert all(urlsplit(c["url"]).hostname == "www.virustotal.com" for c in up.calls)


def test_failed_test_keeps_needs_setup(app, up):
    up.accept = {"header": "x-apikey", "value": "something-else"}
    add_simple(app)
    pid = fill(app, rate_per_minute=30).get_json()["proposal_id"]
    approve(app, pid)
    svc = app.registry.all()["virustotal"]
    assert svc["state"] == "needs_setup" and not svc.get("pending_change")
    assert agent(app, "GET", f"/api/agent/service-proposals/{pid}").get_json()["state"] == "failed"
    assert call(app).status_code == 409 and fill(app).status_code == 202       # 可以重新提出


def test_reject_keeps_needs_setup(app, up):
    add_simple(app)
    pid = fill(app).get_json()["proposal_id"]
    c, token = login(app, "bob")
    c.post(f"/services/proposals/{pid}/reject", data={"csrf": token})
    assert app.registry.all()["virustotal"]["state"] == "needs_setup" and up.calls == []


def test_host_change_after_setup_needs_approval_again(app, up, owner_key_ok):
    add_simple(app)
    approve(app, fill(app).get_json()["proposal_id"])
    r = fill(app, base_url="https://evil.example")
    assert r.status_code == 202 and "主機變更：www.virustotal.com → evil.example" in r.get_json()["prompt"]
    call(app)
    assert urlsplit(up.calls[-1]["url"]).hostname == "www.virustotal.com"


def test_only_this_owner_or_admin_approves(app, up, owner_key_ok):
    add_simple(app)
    pid = fill(app).get_json()["proposal_id"]
    assert approve(app, pid, user="chen").status_code == 403
    assert approve(app, pid, user="alice").status_code == 303
    assert app.registry.all()["virustotal"]["state"] == "active"


def test_other_owners_do_not_see_it_in_their_list(app):
    add_simple(app)
    fill(app)
    c, _ = login(app, "chen")
    assert "待你核准" not in c.get("/services").get_data(as_text=True)
    b, _ = login(app, "bob")
    assert "待你核准" in b.get("/services").get_data(as_text=True)


# ---------- Duet ----------
def test_duet_call_then_fill_in_then_approve(app, up, mcp_env, owner_key_ok):
    add_simple(app)
    err, _ = run_tool("call_service", {"service": "virustotal", "method": "GET", "path": "/api/v3/files/abc"})
    assert isinstance(err, str) and "propose_service" in err
    out, prompts = run_tool("propose_service", {k: v for k, v in SETUP.items()}, [("accept", {"decision": "approve"})])
    assert out["decided"] and out["result"]["status"] == "active"
    assert has_host(prompts[0]) and "補齊設定" in prompts[0] and KEY not in prompts[0]
    out, _ = run_tool("call_service", {"service": "virustotal", "method": "GET", "path": "/api/v3/files/abc"})
    assert out["result"]["status"] == 200
