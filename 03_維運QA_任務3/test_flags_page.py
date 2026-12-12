"""功能開關管理頁 /flags：管理員切換、非管理員被擋、CSRF、稽核紀錄、OFF 時伺服器端也擋。"""
import json

import pytest

import flags
from test_leakguard import app, login, post_revoke  # noqa: F401 - app fixture（每個測試用獨立的 flags.json）


def read_flags():
    with open(flags.FLAGS_PATH, encoding="utf-8") as fh:
        return json.load(fh)


def save(c, token, flag="one_click_revoke", enabled="0", rollout="100", **extra):
    data = {"enabled": enabled, "rollout": rollout, **extra}
    if token is not None:
        data["csrf"] = token
    return c.post(f"/flags/{flag}", data=data)


def flag_audit(app):
    return [e for e in app.store.get_audit() if e["action"] == "flag_set"]


# ---------- 頁面 ----------
def test_admin_sees_both_flags_with_state_and_rollout(app):
    flags.set_flag("severity_notify", enabled=False, rollout=40)
    c, _ = login(app, "alice")
    r = c.get("/flags")
    page = r.get_data(as_text=True)
    assert r.status_code == 200
    for text in ("one_click_revoke", "severity_notify", "一鍵撤銷", "依嚴重度通知", "40%", 'role="switch"',
                 'type="range"'):
        assert text in page
    revoke = page.split('id="flag-one_click_revoke"')[1].split("</section>")[0]
    notify = page.split('id="flag-severity_notify"')[1].split("</section>")[0]
    assert ">ON<" in revoke and "100%" in revoke
    assert ">OFF<" in notify and "40%" in notify


def test_nav_link_only_for_admin(app):
    admin, _ = login(app, "alice")
    assert 'href="/flags"' in admin.get("/alerts").get_data(as_text=True)
    for user in ("bob", "dana"):
        c, _ = login(app, user)
        assert 'href="/flags"' not in c.get("/alerts").get_data(as_text=True)


@pytest.mark.parametrize("user", ["bob", "chen", "dana"])
def test_non_admin_cannot_view(app, user):
    c, _ = login(app, user)
    assert c.get("/flags").status_code == 403


def test_anonymous_redirected_or_rejected(app):
    c = app.test_client()
    assert c.get("/flags", headers={"Accept": "text/html"}).status_code == 302
    assert c.get("/flags").status_code == 401
    assert c.post("/flags/one_click_revoke", data={"enabled": "0", "rollout": "100"}).status_code == 401
    assert read_flags()["one_click_revoke"]["enabled"] is True


# ---------- 切換 ----------
def test_admin_switches_off_and_on_takes_effect_immediately(app):
    admin, at = login(app, "alice")
    owner, ot = login(app, "bob")
    r = save(admin, at, enabled="0")
    assert r.status_code == 303 and r.headers["Location"].endswith("/flags")
    assert read_flags()["one_click_revoke"]["enabled"] is False
    assert "已儲存 一鍵撤銷：OFF" in admin.get("/flags").get_data(as_text=True)
    assert post_revoke(owner, ot, 1).status_code == 404            # 立刻生效，不用重啟

    save(admin, at, enabled="1")
    assert read_flags()["one_click_revoke"]["enabled"] is True
    assert post_revoke(owner, ot, 1).status_code == 200


def test_admin_changes_rollout(app):
    admin, at = login(app, "alice")
    save(admin, at, flag="severity_notify", enabled="1", rollout="25")
    f = read_flags()["severity_notify"]
    assert f == {**f, "enabled": True, "rollout": 25}
    assert f["owner"] == "維運/QA" and f["expires"] == "2026-12-15"          # 其他欄位保留
    save(admin, at, flag="severity_notify", enabled="1", rollout="0")
    assert read_flags()["severity_notify"]["rollout"] == 0
    assert all(not flags.is_on("severity_notify", u) for u in ("alice", "bob", "chen", "dana"))


@pytest.mark.parametrize("rollout", ["101", "-1", "abc", "", "1.5", "５０"])
def test_bad_rollout_is_not_saved(app, rollout):
    admin, at = login(app, "alice")
    before = read_flags()
    r = save(admin, at, enabled="0", rollout=rollout)
    assert r.status_code == 303
    assert read_flags() == before
    assert "沒有存檔" in admin.get("/flags").get_data(as_text=True)
    assert flag_audit(app) == []


@pytest.mark.parametrize("enabled", [None, "", "yes", "2"])
def test_bad_state_rejected(app, enabled):
    admin, at = login(app, "alice")
    data = {"csrf": at, "rollout": "50"}
    if enabled is not None:
        data["enabled"] = enabled
    assert admin.post("/flags/one_click_revoke", data=data).status_code == 400
    assert read_flags()["one_click_revoke"]["rollout"] == 100


def test_unknown_or_unlisted_flag_404(app):
    admin, at = login(app, "alice")
    assert save(admin, at, flag="nope").status_code == 404
    assert save(admin, at, flag="agent_proxy").status_code == 404           # 頁面只管這兩個


# ---------- 權限與 CSRF ----------
@pytest.mark.parametrize("user", ["bob", "chen", "dana"])
def test_non_admin_cannot_change(app, user):
    c, t = login(app, user)
    assert save(c, t).status_code == 403
    assert read_flags()["one_click_revoke"]["enabled"] is True
    assert ("flag_denied", user) in [(e["action"], e["user"]) for e in app.store.get_audit()]


@pytest.mark.parametrize("token", [None, "wrong-token"])
def test_missing_or_wrong_csrf_rejected(app, token):
    admin, _ = login(app, "alice")
    assert save(admin, token).status_code == 403
    assert read_flags()["one_click_revoke"]["enabled"] is True
    assert flag_audit(app) == []


def test_csrf_from_another_session_rejected(app):
    _, other = login(app, "alice")
    admin, _ = login(app, "alice")
    assert save(admin, other).status_code == 403


# ---------- 稽核紀錄 ----------
def test_audit_records_who_when_which_before_after(app):
    admin, at = login(app, "alice")
    save(admin, at, flag="severity_notify", enabled="0", rollout="30")
    (entry,) = flag_audit(app)
    assert entry["user"] == "alice" and entry["flag"] == "severity_notify" and entry["via"] == "web"
    assert entry["before"] == {"enabled": True, "rollout": 100}
    assert entry["after"] == {"enabled": False, "rollout": 30}
    assert entry["time"].endswith("+00:00")
    page = admin.get("/flags").get_data(as_text=True)
    assert "ON 100% → <b>OFF 30%</b>" in page and "alice" in page.split("最近的修改")[1]


def test_json_api_uses_same_audit(app):
    admin, at = login(app, "alice")
    r = admin.post("/admin/flags/one_click_revoke", json={"enabled": False}, headers={"X-CSRF-Token": at})
    assert r.status_code == 200
    (entry,) = flag_audit(app)
    assert entry["via"] == "api" and entry["before"]["enabled"] is True and entry["after"]["enabled"] is False
    assert "API" in admin.get("/flags").get_data(as_text=True).split("最近的修改")[1]


# ---------- OFF 時伺服器端也擋 ----------
def test_revoke_off_blocks_server_side_even_with_valid_csrf(app):
    admin, at = login(app, "alice")
    save(admin, at, enabled="0")
    for user in ("alice", "bob"):
        c, t = login(app, user)
        assert post_revoke(c, t, 1).status_code == 404
    assert app.store.get_alert(1)["status"] != "revoked"
    assert ("revoke_denied", "flag_off") in [(e["action"], e.get("reason")) for e in app.store.get_audit()]


def test_revoke_rollout_zero_blocks_everyone(app):
    admin, at = login(app, "alice")
    save(admin, at, enabled="1", rollout="0")
    c, t = login(app, "bob")
    assert post_revoke(c, t, 1).status_code == 404


def test_severity_notify_off_stops_grading_server_side(app):
    admin, at = login(app, "alice")
    c, _ = login(app, "bob")
    graded = {n["id"]: n["channel"] for n in c.get("/api/notifications").get_json()}
    assert len(set(graded.values())) > 1
    save(admin, at, flag="severity_notify", enabled="0")
    off = {n["id"]: n["channel"] for n in c.get("/api/notifications").get_json()}
    assert len(set(off.values())) == 1 and off != graded


# ---------- toggle（JSON，立即生效）----------
def toggle(c, token, flag="one_click_revoke", **body):
    headers = {"X-CSRF-Token": token} if token is not None else {}
    return c.post(f"/flags/{flag}", json=body, headers=headers)


def test_toggle_switches_immediately_and_returns_state(app):
    admin, at = login(app, "alice")
    owner, ot = login(app, "bob")
    r = toggle(admin, at, enabled=False)
    assert r.status_code == 200 and r.get_json() == {"ok": True, "flag": "one_click_revoke", "label": "一鍵撤銷",
                                                       "enabled": False, "rollout": 100}
    assert read_flags()["one_click_revoke"]["enabled"] is False
    assert post_revoke(owner, ot, 1).status_code == 404
    assert toggle(admin, at, enabled=True).get_json()["enabled"] is True
    assert post_revoke(owner, ot, 1).status_code == 200
    entries = flag_audit(app)
    assert [(e["before"]["enabled"], e["after"]["enabled"], e["via"]) for e in entries] == [
        (True, False, "web"), (False, True, "web")]


def test_rollout_slider_saves_only_rollout(app):
    admin, at = login(app, "alice")
    toggle(admin, at, flag="severity_notify", enabled=False)
    r = toggle(admin, at, flag="severity_notify", rollout=35)
    assert r.get_json()["rollout"] == 35 and r.get_json()["enabled"] is False
    assert read_flags()["severity_notify"] == {**read_flags()["severity_notify"], "enabled": False, "rollout": 35}


@pytest.mark.parametrize("body", [
    {}, {"enabled": "false"}, {"enabled": 0}, {"enabled": None}, {"rollout": 101}, {"rollout": -1},
    {"rollout": "abc"}, {"rollout": None}, {"rollout": True}, {"rollout": 1.5}, {"enabled": True, "owner": "x"},
])
def test_toggle_bad_body_rejected_with_message(app, body):
    admin, at = login(app, "alice")
    before = read_flags()
    r = admin.post("/flags/one_click_revoke", json=body, headers={"X-CSRF-Token": at})
    assert r.status_code == 400 and r.get_json()["error"]
    assert read_flags() == before and flag_audit(app) == []


@pytest.mark.parametrize("token", [None, "wrong-token"])
def test_toggle_without_csrf_rejected(app, token):
    admin, _ = login(app, "alice")
    assert toggle(admin, token, enabled=False).status_code == 403
    assert read_flags()["one_click_revoke"]["enabled"] is True and flag_audit(app) == []


@pytest.mark.parametrize("user", ["bob", "chen", "dana"])
def test_toggle_by_non_admin_rejected(app, user):
    c, t = login(app, user)
    assert toggle(c, t, enabled=False).status_code == 403
    assert toggle(c, t, rollout=0).status_code == 403
    assert read_flags()["one_click_revoke"] == {**read_flags()["one_click_revoke"], "enabled": True, "rollout": 100}


def test_toggle_anonymous_rejected(app):
    r = app.test_client().post("/flags/one_click_revoke", json={"enabled": False})
    assert r.status_code == 401 and read_flags()["one_click_revoke"]["enabled"] is True


# ---------- 告警頁上方的開關 ----------
def flagbar(html):
    return html.split('aria-label="功能開關"')[1].split("</section>")[0]


def test_alerts_page_admin_gets_working_switches(app):
    admin, _ = login(app, "alice")
    html = admin.get("/alerts").get_data(as_text=True)
    bar = flagbar(html)
    assert bar.count('role="switch"') == 2 and "disabled" not in bar
    assert 'data-flag="one_click_revoke"' in bar and 'data-flag="severity_notify"' in bar
    assert 'fetch("/flags/" + encodeURIComponent(flag)' in html     # 切換的程式有載入


@pytest.mark.parametrize("user", ["bob", "dana"])
def test_alerts_page_non_admin_sees_state_only(app, user):
    flags.set_flag("severity_notify", enabled=False)
    c, _ = login(app, user)
    html = c.get("/alerts").get_data(as_text=True)
    bar = flagbar(html)
    assert bar.count('role="switch"') == 2 and bar.count(" disabled aria-disabled=true") == 2
    assert "只有管理員能切換" in bar and ">OFF<" in bar and ">ON<" in bar
    assert 'fetch("/flags/"' not in html                            # 非管理員不載入切換程式


def test_alerts_page_says_when_rollout_excludes_you(app):
    flags.set_flag("one_click_revoke", rollout=0)
    c, _ = login(app, "bob")
    assert "尚未開放給你" in flagbar(c.get("/alerts").get_data(as_text=True))
