"""「服務」頁：範本、白話權限、測試連線與自動偵測、key 不外流、立即生效。"""
import json
import os
import shutil
from urllib.parse import parse_qs, urlsplit

import pytest

import flags
from app import create_app
from service_probe import RateGate
from test_leakguard import login

HERE = os.path.dirname(__file__)
DUET = "duet-test-token"
VT_KEY = "vt-fake-key-for-tests-0123456789abcdef"     # 假的 key，只在測試裡使用


class Upstream:
    """假的外部服務：只有帶對 key 的方式才回 200，其他回 401。"""

    def __init__(self):
        self.calls = []
        self.accept = {"header": "x-apikey", "value": VT_KEY}   # 預設像 VirusTotal
        self.open_paths = set()                                   # 不需要認證的路徑
        self.fixed_status = None                                  # 設了就一律回這個狀態碼
        self.down = False

    def __call__(self, method, url, headers, data):
        self.calls.append({"method": method, "url": url, "headers": dict(headers)})
        if self.down:
            raise OSError("down")
        parts = urlsplit(url)
        a = self.accept
        ok = parts.path in self.open_paths
        if a.get("header"):
            ok = ok or headers.get(a["header"]) == a["value"]
        if a.get("param"):
            ok = ok or parse_qs(parts.query).get(a["param"]) == [a["value"]]
        status = self.fixed_status or (200 if ok else 401)
        return status, "application/json", json.dumps({"echo": dict(headers), "url": url}).encode()


@pytest.fixture
def up():
    return Upstream()


@pytest.fixture
def app(tmp_path, monkeypatch, up):
    path = tmp_path / "flags.json"
    shutil.copy(os.path.join(HERE, "flags.json"), path)
    monkeypatch.setattr(flags, "FLAGS_PATH", str(path))
    a = create_app(secret_key="test-only-key", database_path=tmp_path / "svc.sqlite3",
                   agent_tokens=f"duet-bot:{DUET},ops-agent:ops-test-token", notify_hook=lambda u, p: None,
                   service_keys={}, forwarder=up, services_path=str(tmp_path / "home" / "services.json"))
    a.probe_host_check = lambda host: None        # 測試不做 DNS 查詢
    return a


VT = {"template": "virustotal", "key": VT_KEY, "agents": ["duet-bot"]}
CUSTOM = {"template": "", "name": "my-api", "base_url": "https://api.example.org", "auth_type": "",
          "access": "read", "test_path": "/v1/me", "rate_per_minute": "30", "agents": ["duet-bot"], "key": VT_KEY}


def add(app, user="bob", csrf=True, **form):
    c, token = login(app, user)
    data = dict(form)
    if csrf:
        data["csrf"] = token
    return c, c.post("/services", data=data)


def try_conn(app, user="bob", **form):
    c, token = login(app, user)
    return c, c.post("/services/test", data={**form, "csrf": token})


def post(app, user, path):
    c, token = login(app, user)
    return c.post(path, data={"csrf": token})


def agent_call(app, method="GET", path="/api/v3/files/abc", service="virustotal", reason=None):
    body = {"service": service, "method": method, "path": path}
    if reason:
        body["reason"] = reason
    return app.test_client().post("/api/agent/proxy", json=body, headers={"Authorization": f"Bearer {DUET}"})


def agent_services(app):
    r = app.test_client().get("/api/agent/services", headers={"Authorization": f"Bearer {DUET}"})
    return {s["service"]: s for s in r.get_json()}


# ---------- 權限 ----------
def test_only_owners_can_use_the_page(app):
    c, _ = login(app, "dana")
    assert c.get("/services").status_code == 403
    assert add(app, user="dana", **VT)[1].status_code == 403
    assert try_conn(app, user="dana", **VT)[1].status_code == 403
    assert app.test_client().get("/services").status_code == 401


def test_csrf_is_required(app):
    assert add(app, csrf=False, **VT)[1].status_code == 403
    c, _ = login(app, "bob")
    assert c.post("/services/test", data=VT).status_code == 403
    assert app.registry.all() == {}


def test_page_shows_simple_choices(app):
    c, _ = login(app, "bob")
    html = c.get("/services").get_data(as_text=True)
    for text in ("服務名稱", "API key", "agent 權限", "只能讀取", "寫入要核准", "全部允許", "Bearer token",
                 "API key 標頭", "網址參數", "Authentication", "測試連線", "進階"):
        assert text in html


# ---------- 範本：只貼 key 就全部填好（不依賴瀏覽器 JavaScript） ----------
def test_template_fills_every_field_on_the_server(app, up):
    _, r = add(app, **VT)
    assert r.status_code == 303
    svc = app.registry.all()["virustotal"]
    assert svc["base_url"] == "https://www.virustotal.com"
    assert svc["auth"] == {"type": "header", "header": "x-apikey", "format": "{key}"}
    assert svc["rate_per_minute"] == 4
    assert svc["access"] == "read" and svc["rules"] == {"allow": [["GET", "/api/v3/*"]], "approve": []}
    assert agent_call(app).status_code == 200
    assert up.calls[-1]["headers"]["x-apikey"] == VT_KEY


def test_github_template_uses_bearer(app, up):
    up.accept = {"header": "Authorization", "value": f"Bearer {VT_KEY}"}
    _, r = add(app, template="github", key=VT_KEY, agents=["duet-bot"])
    assert r.status_code == 303                                  # 範本名稱 github-api，不和內建的 github 衝突
    _, r = add(app, template="github", name="gh", key=VT_KEY, agents=["duet-bot"])
    assert r.status_code == 303
    assert app.registry.all()["github-api"]["auth"]["format"] == "Bearer {key}"
    assert agent_call(app, service="gh", path="/user").status_code == 200
    assert agent_call(app, service="gh", method="POST", path="/user/repos").status_code == 403


# ---------- 白話權限 → 規則 ----------
@pytest.mark.parametrize("access,allowed,pending,denied", [
    ("read", ["GET"], [], ["POST", "DELETE"]),
    ("approve_writes", ["GET"], ["POST", "PUT", "PATCH", "DELETE"], []),
    ("all", ["GET", "POST", "DELETE"], [], []),
])
def test_access_choices_become_rules(app, access, allowed, pending, denied):
    add(app, **{**VT, "access": access})
    for m in allowed:
        assert agent_call(app, method=m).status_code == 200, m
    for m in pending:
        assert agent_call(app, method=m, reason="needed").status_code == 202, m
    for m in denied:
        assert agent_call(app, method=m).status_code == 403, m
    assert agent_call(app, path="/api/v2/x").status_code == 403   # 範本的路徑範圍是 /api/v3


def test_approve_writes_goes_to_the_owner(app, up):
    add(app, **{**VT, "access": "approve_writes"})
    r = agent_call(app, method="POST", path="/api/v3/comments", reason="add a note")
    assert r.status_code == 202
    c, token = login(app, "bob")
    r = c.post(f"/proxy-requests/{r.get_json()['request_id']}/approve", headers={"X-CSRF-Token": token})
    assert r.status_code == 200 and up.calls[-1]["method"] == "POST"


def test_custom_raw_rules_in_advanced(app):
    _, r = add(app, **{**VT, "access": "custom", "rules_allow": "GET /api/v3/files/*", "rules_approve": ""})
    assert r.status_code == 303
    assert agent_call(app).status_code == 200
    assert agent_call(app, path="/api/v3/urls/x").status_code == 403


# ---------- 測試連線與自動偵測 ----------
def test_auto_detect_finds_the_header_and_stops(app, up):
    res = try_conn(app, **CUSTOM)[1].get_json()
    assert res["ok"] and res["auth"] == {"type": "header", "header": "x-apikey", "format": "{key}"}
    labels = [a["label"] for a in res["attempts"]]
    assert labels[0] == "不帶 key（基準）" and labels[-1] == "x-apikey 標頭"
    assert len(up.calls) == 4                                  # 基準 + Bearer + x-api-key + x-apikey，成功就停
    assert set(up.calls[0]["headers"]) == {"User-Agent"}       # 基準不帶 key
    assert all(urlsplit(c["url"]).hostname == "api.example.org" for c in up.calls)
    assert all("?" not in c["url"] for c in up.calls)          # 自動偵測不試網址參數


def test_detected_method_is_saved_and_used_after(app, up):
    c, token = login(app, "bob")
    c.post("/services/test", data={**CUSTOM, "csrf": token})
    assert c.post("/services", data={**CUSTOM, "csrf": token}).status_code == 303
    svc = app.registry.all()["my-api"]
    assert svc["auth"]["header"] == "x-apikey" and svc["verified"]["status"] == 200
    up.calls.clear()
    assert agent_call(app, service="my-api", path="/v1/me").status_code == 200
    assert len(up.calls) == 1                                  # 之後固定用，不再偵測


def test_auto_without_a_successful_test_cannot_be_saved(app):
    _, r = add(app, **CUSTOM)
    assert r.status_code == 400 and "測試連線" in r.get_data(as_text=True)


def test_test_result_for_another_key_does_not_count(app):
    c, token = login(app, "bob")
    c.post("/services/test", data={**CUSTOM, "csrf": token})
    r = c.post("/services", data={**CUSTOM, "key": "another-key-12345678", "csrf": token})
    assert r.status_code == 400


def test_no_test_path_means_no_detection(app, up):
    r = try_conn(app, **{**CUSTOM, "test_path": ""})[1]
    assert r.status_code == 400 and "測試路徑" in r.get_json()["message"]
    assert up.calls == []


def test_open_path_cannot_be_used_for_detection(app, up):
    up.open_paths.add("/v1/me")
    res = try_conn(app, **CUSTOM)[1].get_json()
    assert not res["ok"] and "不需要認證" in res["message"] and len(up.calls) == 1


def test_baseline_must_be_401_or_403(app, up):
    up.fixed_status = 404
    res = try_conn(app, **CUSTOM)[1].get_json()
    assert not res["ok"] and "404" in res["message"] and len(up.calls) == 1


def test_wrong_key_says_header_or_key_may_be_wrong(app, up):
    res = try_conn(app, **{**CUSTOM, "key": "a-different-wrong-key"})[1].get_json()
    assert not res["ok"] and "標頭或 key 可能填錯" in res["message"]
    assert len(up.calls) == 7                                  # 基準 + 6 種標頭


def test_explicit_method_tries_only_that_one(app, up):
    res = try_conn(app, **{**CUSTOM, "auth_type": "bearer"})[1].get_json()
    assert not res["ok"] and "標頭或 key 可能填錯" in res["message"] and len(up.calls) == 2


def test_query_param_only_when_chosen(app, up):
    up.accept = {"param": "apikey", "value": VT_KEY}
    assert not try_conn(app, **CUSTOM)[1].get_json()["ok"]                    # 自動偵測不試網址參數
    assert all("?" not in c["url"] for c in up.calls)
    up.calls.clear()
    res = try_conn(app, **{**CUSTOM, "auth_type": "query", "auth_param": "apikey"})[1].get_json()
    assert res["ok"] and "apikey=" in up.calls[-1]["url"]
    assert VT_KEY not in json.dumps(res)


def test_query_param_service_works_for_agents(app, up):
    up.accept = {"param": "apikey", "value": VT_KEY}
    _, r = add(app, **{**CUSTOM, "auth_type": "query", "auth_param": "apikey"})
    assert r.status_code == 303
    r = agent_call(app, service="my-api", path="/v1/me?x=1")
    assert r.status_code == 200 and VT_KEY not in r.get_data(as_text=True)
    assert parse_qs(urlsplit(up.calls[-1]["url"]).query) == {"x": ["1"], "apikey": [VT_KEY]}


def test_attempts_follow_the_rate_limit(app, up):
    up.accept = {"header": "api-key", "value": VT_KEY}          # 候選清單第 5 個
    res = try_conn(app, **{**CUSTOM, "rate_per_minute": "3"})[1].get_json()
    assert not res["ok"] and "每分鐘上限" in res["message"] and len(up.calls) == 3
    res = try_conn(app, **{**CUSTOM, "rate_per_minute": "3"})[1].get_json()
    assert "每分鐘上限" in res["message"] and len(up.calls) == 3   # 一分鐘內不再送出


def test_virustotal_template_test_fits_in_four_per_minute(app, up):
    res = try_conn(app, **VT)[1].get_json()
    assert res["ok"] and len(up.calls) == 2                     # 範本已知標頭：基準 + 1 次


def test_rate_gate_resets_after_a_minute():
    now = [0.0]
    gate = RateGate(clock=lambda: now[0])
    assert [gate.take("h", 2) for _ in range(3)] == [True, True, False]
    now[0] = 61
    assert gate.take("h", 2)


def test_unreachable_service(app, up):
    up.down = True
    res = try_conn(app, **CUSTOM)[1].get_json()
    assert not res["ok"] and "連不到" in res["message"]


def test_test_connection_refuses_private_hosts(app, up):
    for url in ("https://localhost", "https://10.0.0.5", "http://api.example.org"):
        assert try_conn(app, **{**CUSTOM, "base_url": url})[1].status_code == 400
    assert up.calls == []


def test_resolved_private_address_is_refused(monkeypatch):
    import socket

    import service_probe
    from service_registry import ServiceError
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("127.0.0.1", 443))])
    with pytest.raises(ServiceError):
        service_probe.resolve_public("evil.example")


def test_bad_test_path_is_refused(app, up):
    for path in ("v1/me", "/../x", "//evil.com/x", "/a%2e%2e"):
        assert try_conn(app, **{**CUSTOM, "test_path": path})[1].status_code == 400, path
    assert up.calls == []


# ---------- key 不外流 ----------
def test_full_key_never_appears_in_pages_api_or_log(app, up):
    c, token = login(app, "bob")
    res = c.post("/services/test", data={**CUSTOM, "csrf": token})
    assert VT_KEY not in res.get_data(as_text=True)
    c.post("/services", data={**CUSTOM, "csrf": token})
    agent_call(app, service="my-api", path="/v1/me")
    page = c.get("/services").get_data(as_text=True)
    assert VT_KEY not in page and "••••" + VT_KEY[-4:] in page and "已測試" in page
    assert VT_KEY not in json.dumps(app.store.get_audit(), ensure_ascii=False)
    assert VT_KEY not in json.dumps(agent_services(app))
    a, _ = login(app, "alice")
    assert VT_KEY not in a.get("/admin/audit").get_data(as_text=True)
    assert VT_KEY not in json.dumps(app.probe_results)


def test_error_page_does_not_echo_the_key(app):
    _, r = add(app, **{**VT, "base_url": "http://x.example"})
    assert r.status_code == 400 and VT_KEY not in r.get_data(as_text=True)


def test_key_is_stored_outside_the_repo(app):
    add(app, **VT)
    assert not os.path.abspath(app.registry.path).startswith(os.path.abspath(os.path.join(HERE, "..")))
    with open(app.registry.path, encoding="utf8") as f:
        assert json.load(f)["virustotal"]["key"] == VT_KEY


def test_default_location_is_under_home(monkeypatch):
    monkeypatch.delenv("LEAKGUARD_SERVICES_PATH")
    from service_registry import default_path
    assert default_path() == os.path.join(os.path.expanduser("~"), ".leakguard", "services.json")


# ---------- 立即生效、停用、刪除 ----------
def test_added_service_shows_in_list_services(app):
    add(app, **VT)
    assert agent_services(app)["virustotal"]["allow"] == ["GET /api/v3/*"]


def test_rate_limit_for_agent_calls(app):
    add(app, **VT)
    assert [agent_call(app).status_code for _ in range(4)] == [200] * 4
    assert agent_call(app).status_code == 429


def test_disable_enable_and_delete(app):
    add(app, **VT)
    assert post(app, "bob", "/services/virustotal/disable").status_code == 303
    assert agent_call(app).status_code == 403 and "virustotal" not in agent_services(app)
    assert post(app, "bob", "/services/virustotal/enable").status_code == 303
    assert agent_call(app).status_code == 200
    assert post(app, "bob", "/services/virustotal/delete").status_code == 303
    assert agent_call(app).status_code == 403 and app.registry.all() == {}
    with open(app.registry.path, encoding="utf8") as f:
        assert VT_KEY not in f.read()


def test_only_the_service_owner_or_admin_can_change_it(app):
    add(app, **VT)
    assert post(app, "chen", "/services/virustotal/disable").status_code == 403
    assert post(app, "alice", "/services/virustotal/disable").status_code == 303
    assert post(app, "bob", "/services/nope/delete").status_code == 404


@pytest.mark.parametrize("override,message", [
    ({"base_url": "https://192.168.1.10"}, "本機"),
    ({"name": "github"}, "內建"),
    ({"name": "Bad Name"}, "名稱"),
    ({"auth_type": "header", "auth_header": "Host"}, "標頭"),
    ({"auth_type": "header", "auth_header": "x-k", "auth_format": "Bearer"}, "{key}"),
    ({"auth_type": "query", "auth_param": "a b"}, "參數"),
    ({"access": "custom", "rules_allow": "GET api"}, "/"),
    ({"access": "custom", "rules_allow": "FETCH /x"}, "方法"),
    ({"prefix": "/../x"}, "/"),
    ({"rate_per_minute": "0"}, "上限"),
    ({"agents": []}, "agent"),
    ({"key": ""}, "key"),
])
def test_bad_input_is_rejected(app, override, message):
    _, r = add(app, **{**VT, **override})
    html = r.get_data(as_text=True)
    assert r.status_code == 400 and message in html and VT_KEY not in html
    assert app.registry.all() == {}


def test_builtin_services_still_work(app, up):
    app.config["SERVICE_KEYS"] = {"httpbin": "httpbin-fake-key-123"}
    r = agent_call(app, service="httpbin", path="/headers")
    assert r.status_code == 200 and up.calls[0]["url"] == "https://httpbin.org/headers"
    assert up.calls[0]["headers"]["Authorization"] == "Bearer httpbin-fake-key-123"
