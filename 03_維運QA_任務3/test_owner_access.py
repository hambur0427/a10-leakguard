"""AI 不能改擁有者設定的服務權限；擁有者在網頁改權限有效並寫稽核紀錄；全新服務由擁有者核准時決定。

全部用假的上游與假 key，不連外。
"""
import pytest

from test_leakguard import login
from test_minimal_services import KEY, add_simple, approve, call, fill, owner_key_ok  # noqa: F401 - fixtures
from test_service_proposals import VT, VT_KEY, agent, app, env_file, propose, up  # noqa: F401

LEVELS = ["read", "approve_writes", "all"]
RULES = {
    "read": {"allow": [["GET", "/api/v3/*"]], "approve": []},
    "approve_writes": {"allow": [["GET", "/api/v3/*"]], "approve": [["POST", "/api/v3/*"], ["PUT", "/api/v3/*"],
                                                                   ["PATCH", "/api/v3/*"], ["DELETE", "/api/v3/*"]]},
}


def write(app, method, path):
    """agent 送需要核准的寫入（帶理由）。"""
    return agent(app, "POST", "/api/agent/proxy",
                 {"service": "virustotal", "method": method, "path": path, "reason": "test write"})


def svc(app):
    return app.registry.all()["virustotal"]


def audit(app, action):
    return [e for e in app.store.get_audit() if e["action"] == action]


# ---------- 1. 補設定（needs_setup）：一律用擁有者的值 ----------
@pytest.mark.parametrize("owner", LEVELS)
@pytest.mark.parametrize("asked", LEVELS)
def test_fill_in_cannot_change_owner_access(app, owner, asked):
    add_simple(app, access=owner)
    r = fill(app, access=asked)
    if asked == owner:
        assert r.status_code == 202                                     # 相同的值：接受
        assert svc(app)["pending_change"]["access"] == owner
    else:                                                               # 較低或較高：拒絕並說明
        assert r.status_code == 400
        err = r.get_json()["error"]
        assert "不能更改" in err and owner in err and "不要帶 access" in err
        assert "pending_change" not in svc(app)
    assert svc(app)["access"] == owner and svc(app)["max_access"] == owner


def test_approved_fill_in_keeps_owner_access(app, up, owner_key_ok):
    add_simple(app, access="approve_writes")
    pid = fill(app).get_json()["proposal_id"]
    prompt = agent(app, "GET", "/api/owner/approvals?include=service",
                   token="bob-owner-test-token").get_json()[0]["prompt"]
    assert "沿用你設定的「可讀寫，但寫入要擁有者核准」" in prompt and "agent 不能更改" in prompt
    approve(app, pid)
    s = svc(app)
    assert s["state"] == "active" and s["access"] == "approve_writes"
    assert ["POST", "/api/v3/*"] in s["rules"]["approve"]
    r = write(app, "POST", "/api/v3/files")
    assert r.status_code == 202 and r.get_json()["pending"]             # 寫入走核准，不是被擋或直接放行
    assert all(c["method"] == "GET" for c in up.calls)


def test_owner_cannot_be_downgraded_by_web_approval_form_on_setup(app, up, owner_key_ok):
    """補設定的核准表單沒有權限選項；就算有人手動送 access，也沿用擁有者目前的設定。"""
    add_simple(app, access="approve_writes")
    pid = fill(app).get_json()["proposal_id"]
    c, token = login(app, "bob")
    c.post(f"/services/proposals/{pid}/approve", data={"csrf": token, "access": "read"})
    assert svc(app)["access"] == "approve_writes"


# ---------- 2. 已啟用的服務：AI 重新 propose 也不能改權限 ----------
@pytest.mark.parametrize("asked", ["read", "all"])
def test_active_service_access_cannot_be_changed_by_ai(app, up, owner_key_ok, asked):
    add_simple(app, access="approve_writes")
    approve(app, fill(app).get_json()["proposal_id"])
    r = fill(app, access=asked, base_url="https://www.virustotal.com", path_prefix="/api/v3")
    assert r.status_code == 400 and "不能更改" in r.get_json()["error"]
    assert svc(app)["access"] == "approve_writes" and "pending_change" not in svc(app)


def test_active_service_reproposal_without_access_keeps_owner_value(app, up, owner_key_ok):
    add_simple(app, access="all")
    approve(app, fill(app).get_json()["proposal_id"])
    pid = fill(app, test_path="/api/v3/users/me").get_json()["proposal_id"]
    approve(app, pid)
    assert svc(app)["access"] == "all"


def test_owner_change_after_ai_proposal_wins(app, up, owner_key_ok):
    """AI 提出變更後，擁有者在網頁把權限改掉：核准時用擁有者最新的設定。"""
    add_simple(app, access="approve_writes")
    approve(app, fill(app).get_json()["proposal_id"])
    pid = fill(app, test_path="/api/v3/users/me").get_json()["proposal_id"]
    c, token = login(app, "bob")
    c.post("/services/virustotal/access", data={"csrf": token, "access": "read"})
    approve(app, pid)
    assert svc(app)["access"] == "read" and svc(app)["rules"] == RULES["read"]


def test_agent_proposed_active_service_is_also_locked(app, up):
    """AI 從 .env 提出、已核准啟用的服務：之後 AI 也不能改權限。"""
    up.accept = {"header": "x-apikey", "value": VT_KEY}
    pid = propose(app, access="read").get_json()["proposal_id"]
    approve(app, pid)
    assert svc(app)["state"] == "active" and svc(app)["access"] == "read"
    r = propose(app, access="all")
    assert r.status_code == 400 and "不能更改" in r.get_json()["error"]
    assert svc(app)["access"] == "read"


def test_mcp_tool_description_says_access_is_owner_only():
    import mcp_server
    doc = mcp_server.propose_service.__doc__
    assert "cannot choose or change the permission" in doc and "omit access" in doc


def test_needs_setup_error_tells_ai_to_omit_access(app):
    add_simple(app, access="approve_writes")
    err = call(app).get_json()["error"]
    assert "omit key_name and access" in err and "approve_writes" in err


# ---------- 3. 全新的服務：預設 read，擁有者核准時決定 ----------
def test_new_service_defaults_to_read(app):
    body = {k: v for k, v in VT.items()}
    agent(app, "POST", "/api/agent/service-proposals", body)
    assert svc(app)["access"] == "read"


@pytest.mark.parametrize("asked,chosen", [("all", "read"), ("read", "approve_writes"), ("approve_writes", "all")])
def test_owner_picks_access_when_approving_new_service(app, up, asked, chosen):
    up.accept = {"header": "x-apikey", "value": VT_KEY}
    pid = propose(app, access=asked, rate_per_minute=30).get_json()["proposal_id"]
    c, token = login(app, "bob")
    html = c.get("/services").get_data(as_text=True)
    assert "核准後的權限" in html and f'<option value="{asked}" selected>' in html
    c.post(f"/services/proposals/{pid}/approve", data={"csrf": token, "access": chosen})
    assert svc(app)["state"] == "active" and svc(app)["access"] == chosen
    entry = audit(app, "service_proposal_approved")[-1]
    assert entry["access"] == chosen and entry["requested_access"] == asked


def test_new_service_approval_rejects_bad_access(app):
    pid = propose(app).get_json()["proposal_id"]
    c, token = login(app, "bob")
    assert c.post(f"/services/proposals/{pid}/approve", data={"csrf": token, "access": "root"}).status_code == 400
    assert svc(app)["state"] == "pending"


# ---------- 4. 擁有者在網頁改權限 ----------
@pytest.mark.parametrize("state", ["needs_setup", "active"])
def test_owner_changes_access_on_web_with_audit(app, up, owner_key_ok, state):
    add_simple(app, access="read")
    if state == "active":
        approve(app, fill(app).get_json()["proposal_id"])
    c, token = login(app, "bob")
    r = c.post("/services/virustotal/access", data={"csrf": token, "access": "approve_writes"})
    assert r.status_code == 303
    s = svc(app)
    assert s["access"] == "approve_writes" and s["max_access"] == "approve_writes"
    if state == "active":
        assert s["rules"] == RULES["approve_writes"]
        assert write(app, "DELETE", "/api/v3/files/x").status_code == 202      # 改成寫入要核准後生效
    (entry,) = audit(app, "service_access_changed")
    assert entry["user"] == "bob" and entry["service"] == "virustotal"
    assert entry["before"] == "read" and entry["after"] == "approve_writes" and entry["time"]
    assert KEY not in str(app.store.get_audit())


def test_access_select_shown_only_to_the_owner(app):
    add_simple(app, access="read")
    b, _ = login(app, "bob")
    assert 'action="/services/virustotal/access"' in b.get("/services").get_data(as_text=True)
    ch, _ = login(app, "chen")
    assert 'action="/services/virustotal/access"' not in ch.get("/services").get_data(as_text=True)


@pytest.mark.parametrize("user,status", [("chen", 403), ("dana", 403)])
def test_other_users_cannot_change_access(app, user, status):
    add_simple(app, access="read")
    c, token = login(app, user)
    assert c.post("/services/virustotal/access", data={"csrf": token, "access": "all"}).status_code == status
    assert svc(app)["access"] == "read"


def test_admin_can_change_access(app):
    add_simple(app, access="read")
    c, token = login(app, "alice")
    c.post("/services/virustotal/access", data={"csrf": token, "access": "all"})
    assert svc(app)["access"] == "all"


@pytest.mark.parametrize("data", [{"access": "all"}, {"csrf": "wrong", "access": "all"}])
def test_access_change_needs_csrf(app, data):
    add_simple(app, access="read")
    c, _ = login(app, "bob")
    assert c.post("/services/virustotal/access", data=data).status_code == 403
    assert svc(app)["access"] == "read" and audit(app, "service_access_changed") == []


@pytest.mark.parametrize("value", ["", "root", "custom"])
def test_access_change_rejects_bad_values(app, value):
    add_simple(app, access="read")
    c, token = login(app, "bob")
    assert c.post("/services/virustotal/access", data={"csrf": token, "access": value}).status_code == 400
    assert svc(app)["access"] == "read"


def test_agent_has_no_endpoint_to_change_access(app):
    add_simple(app, access="read")
    r = app.test_client().post("/services/virustotal/access", data={"access": "all"},
                               headers={"Authorization": "Bearer duet-test-token"})
    assert r.status_code == 401 and svc(app)["access"] == "read"
