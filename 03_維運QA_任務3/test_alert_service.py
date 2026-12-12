"""告警連到外部服務：撤銷告警時，LeakGuard 立刻停用那個服務（agent 就不能再用這把 key）。

只用假 key 與本機設定檔，不連任何外部主機。
"""
import os
import shutil

import pytest

import flags
from app import create_app
from service_registry import make_auth, rules_for
from test_leakguard import login

HERE = os.path.dirname(__file__)
DUET = "duet-test-token"          # 測試用假 token
OPS = "ops-test-token"
FAKE_KEY = "fake-threads-token-0000"


@pytest.fixture
def app(tmp_path, monkeypatch):
    path = tmp_path / "flags.json"
    shutil.copy(os.path.join(HERE, "flags.json"), path)
    monkeypatch.setattr(flags, "FLAGS_PATH", str(path))
    a = create_app(secret_key="test-only-key", database_path=tmp_path / "alerts.sqlite3",
                   agent_tokens=f"duet-bot:{DUET},ops-agent:{OPS}", notify_hook=lambda url, payload: None,
                   services_path=tmp_path / "services.json")
    add = a.registry.add
    add("threads", "https://graph.threads.com", make_auth("query", param="access_token"), "approve_writes",
        rules_for("approve_writes"), 30, ["duet-bot"], FAKE_KEY, "bob", verified=True)
    add("chen-svc", "https://api.example.com", make_auth("bearer"), "read",
        rules_for("read"), 30, ["duet-bot", "ops-agent"], "fake-chen-key-0000", "chen", verified=True)
    return a


def report(app, token=DUET, **extra):
    body = {"repo": "team/api", "type": "Threads token", "severity": "high",
            "location": "deploy/mcp.json:3", "last4": "ab12", **extra}
    return app.test_client().post("/api/agent/leaks", json=body, headers={"Authorization": f"Bearer {token}"})


def revoke(app, user, alert_id):
    c, token = login(app, user)
    return c.post(f"/alerts/{alert_id}/revoke", data={"csrf": token})


def audit(app, action):
    return [e for e in app.store.get_audit() if e["action"] == action]


# ---------- agent 回報時指定服務 ----------
def test_agent_can_name_its_service_when_reporting(app):
    r = report(app, service="threads")
    assert r.status_code == 201 and r.get_json()["alert"]["service"] == "threads"
    entry = audit(app, "leak_reported")[-1]
    assert entry["service"] == "threads" and FAKE_KEY not in str(app.store.get_audit())


@pytest.mark.parametrize("service", ["no-such-service", "THREADS-x"])
def test_unknown_service_rejected(app, service):
    r = report(app, service=service)
    assert r.status_code == 400 and "list_services" in r.get_json()["error"]


def test_agent_cannot_link_a_service_it_cannot_use(app):
    # ops-agent 不在 threads 的 agents 名單裡
    assert report(app, token=OPS, service="threads").status_code == 400


def test_report_without_service_still_works(app):
    r = report(app)
    assert r.status_code == 201 and "service" not in r.get_json()["alert"]


# ---------- 撤銷時停用服務 ----------
def test_one_click_revoke_disables_linked_service(app):
    alert_id = report(app, service="threads").get_json()["alert"]["id"]
    assert app.registry.active("threads")
    r = revoke(app, "bob", alert_id)
    body = r.get_json()
    assert r.status_code == 200 and body["service"] == {"name": "threads", "result": "disabled"}
    assert not app.registry.active("threads")
    assert any("已停用服務 threads" in s for s in body["checklist"])
    entry = audit(app, "service_disabled")[-1]
    assert entry["service"] == "threads" and entry["alert"] == alert_id and entry["reason"] == "revoke"


def test_agent_call_refused_after_revoke(app):
    alert_id = report(app, service="threads").get_json()["alert"]["id"]
    revoke(app, "bob", alert_id)
    r = app.test_client().post("/api/agent/proxy", headers={"Authorization": f"Bearer {DUET}"},
                               json={"service": "threads", "method": "GET", "path": "/v1.0/me"})
    assert r.status_code in (403, 404, 409) and FAKE_KEY not in r.get_data(as_text=True)


def test_revoke_without_link_keeps_services_and_numbering(app):
    alert_id = report(app).get_json()["alert"]["id"]
    body = revoke(app, "bob", alert_id).get_json()
    assert body["service"] is None and app.registry.active("threads")
    assert [s.split(".")[0] for s in body["checklist"]] == ["1", "2", "3", "4", "5"]


def test_approving_agent_revoke_request_also_disables(app):
    alert_id = report(app, service="threads").get_json()["alert"]["id"]
    c = app.test_client()
    req = c.post(f"/api/agent/alerts/{alert_id}/revoke-requests", json={"reason": "found in a public config"},
                 headers={"Authorization": f"Bearer {DUET}"}).get_json()["request"]
    bob, token = login(app, "bob")
    body = bob.post(f"/revoke-requests/{req['id']}/approve", data={"csrf": token}).get_json()
    assert body["service"] == {"name": "threads", "result": "disabled"}
    assert not app.registry.active("threads")


def test_service_of_another_owner_is_not_disabled(app):
    # 告警在 bob 的 repo，但連結的服務是 chen 的：bob 撤銷告警，不能替 chen 停用服務
    alert_id = report(app, service="chen-svc").get_json()["alert"]["id"]
    body = revoke(app, "bob", alert_id).get_json()
    assert body["service"] == {"name": "chen-svc", "result": "not_allowed"}
    assert app.registry.active("chen-svc")
    assert any("請它的擁有者" in s for s in body["checklist"])
    assert audit(app, "service_disable_skipped")[-1]["result"] == "not_allowed"


def test_admin_can_disable_any_linked_service(app):
    alert_id = report(app, service="chen-svc").get_json()["alert"]["id"]
    assert revoke(app, "alice", alert_id).get_json()["service"]["result"] == "disabled"
    assert not app.registry.active("chen-svc")


def test_deleted_or_already_disabled_service(app):
    a1 = report(app, service="threads").get_json()["alert"]["id"]
    a2 = report(app, service="threads").get_json()["alert"]["id"]
    assert revoke(app, "bob", a1).get_json()["service"]["result"] == "disabled"
    assert revoke(app, "bob", a2).get_json()["service"]["result"] == "already"
    a3 = report(app, service="threads").get_json()["alert"]["id"]
    app.registry.delete("threads")
    assert revoke(app, "bob", a3).get_json()["service"]["result"] == "missing"


# ---------- 擁有者在告警頁連結服務 ----------
def link(app, user, alert_id, service, csrf=True):
    c, token = login(app, user)
    data = {"service": service, **({"csrf": token} if csrf else {})}
    return c.post(f"/alerts/{alert_id}/service", data=data)


def test_owner_links_seed_alert_then_revoke_disables(app):
    r = link(app, "bob", 1, "threads")                    # 種子告警 #1 在 team/api
    assert r.status_code == 303 and app.store.get_alert(1)["service"] == "threads"
    assert audit(app, "alert_service_linked")[-1]["service"] == "threads"
    assert revoke(app, "bob", 1).get_json()["service"]["result"] == "disabled"


def test_owner_can_unlink(app):
    link(app, "bob", 1, "threads")
    assert link(app, "bob", 1, "").status_code == 303
    assert "service" not in app.store.get_alert(1)


@pytest.mark.parametrize("user,alert_id,service,status", [
    ("dana", 1, "threads", 403),        # 一般成員
    ("chen", 1, "chen-svc", 403),       # 不是這個 repo 的擁有者
    ("bob", 1, "chen-svc", 403),        # 不能連到別人的服務
    ("bob", 1, "no-such", 400),
    ("bob", 999, "threads", 404),
])
def test_link_checks(app, user, alert_id, service, status):
    assert link(app, user, alert_id, service).status_code == status
    if alert_id == 1:
        assert "service" not in app.store.get_alert(1)


def test_link_requires_csrf(app):
    assert link(app, "bob", 1, "threads", csrf=False).status_code in (400, 403)
    assert "service" not in app.store.get_alert(1)


def test_alerts_page_shows_link_select_and_badge(app):
    link(app, "bob", 1, "threads")
    c, _ = login(app, "bob")
    html = c.get("/alerts").get_data(as_text=True)
    assert "服務：threads" in html and 'action="/alerts/1/service"' in html
    assert '<option value="threads" selected' in html
    assert '<option value="chen-svc"' not in html           # 只列自己管理的服務
    dana, _ = login(app, "dana")
    assert "/service\"" not in dana.get("/alerts").get_data(as_text=True)
