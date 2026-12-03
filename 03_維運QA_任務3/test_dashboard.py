"""Dashboard display, authorization and B's read-only data contract."""
import re
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

import flags
from test_leakguard import app, login, post_revoke


def content(client):
    response = client.get("/admin/dashboard")
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    return response.get_data(as_text=True)


def metric(html, name):
    return re.search(r'<span id="' + name + r'"[^>]*>([^<]+)</span>', html).group(1)


def flag_row(html, name):
    return re.search(r'<tr id="flag-' + name + r'">(.*?)</tr>', html, re.S).group(1)


def test_dashboard_empty_samples(app):
    admin, _ = login(app, "alice")
    html = content(admin)
    assert metric(html, "revoke-count") == "0"
    assert metric(html, "median-seconds") == "尚無樣本"
    assert 'lang="zh-Hant"' in html
    assert 'name="viewport"' in html
    assert "不是 API 執行延遲" in html


@pytest.mark.parametrize("name", ["bob", "chen", "dana"])
def test_dashboard_non_admin_rejected(app, name):
    client, _ = login(app, name)
    response = client.get("/admin/dashboard")
    assert response.status_code == 403
    assert "成功撤銷次數" not in response.get_data(as_text=True)


def test_dashboard_anonymous_rejected(app):
    response = app.test_client().get("/admin/dashboard")
    assert response.status_code == 401


def test_dashboard_tracks_revoke_and_ignores_duplicate_and_denial(app, monkeypatch):
    now = datetime(2026, 12, 3, 8, tzinfo=timezone.utc)

    class FrozenDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return now

    monkeypatch.setattr("app.datetime", FrozenDatetime)
    # Support both current main and B's published SQLite fixture without changing it.
    store = getattr(app, "store", None)
    for alert_id, seconds in [(1, 10), (2, 30)]:
        created_at = (now - timedelta(seconds=seconds)).isoformat()
        if store is None:
            app.alerts[alert_id - 1]["created_at"] = created_at
        else:
            import sqlite3
            with sqlite3.connect(store.path) as db:
                db.execute("UPDATE alerts SET created_at = ? WHERE id = ?", (created_at, alert_id))
    owner, token = login(app, "bob")
    admin, _ = login(app, "alice")
    assert post_revoke(owner, token, 1).status_code == 200
    assert metric(content(admin), "median-seconds") == "10.00"
    assert post_revoke(owner, token, 2).status_code == 200
    assert post_revoke(owner, token, 1).status_code == 409
    assert post_revoke(owner, token, 4).status_code == 403
    html = content(admin)
    assert metric(html, "revoke-count") == "2"
    assert metric(html, "median-seconds") == "20.00"
    assert admin.get("/admin/metrics").get_json() == {
        "revoke_count": 2, "median_revoke_duration_seconds": 20,
    }


@pytest.mark.parametrize("enabled", [True, False])
def test_dashboard_displays_both_flag_states(app, enabled):
    for name in ("one_click_revoke", "severity_notify"):
        flags.set_flag(name, enabled=enabled, rollout=100)
    admin, _ = login(app, "alice")
    html = content(admin)
    expected = "ON" if enabled else "OFF"
    for name in ("one_click_revoke", "severity_notify"):
        row = flag_row(html, name)
        assert re.findall(r'<td class="(?:on|off)">(ON|OFF)</td>', row) == [expected, expected]
        assert "100%" in row


def test_dashboard_distinguishes_global_switch_from_zero_rollout(app):
    flags.set_flag("one_click_revoke", enabled=True, rollout=0)
    flags.set_flag("severity_notify", enabled=False, rollout=100)
    admin, _ = login(app, "alice")
    html = content(admin)
    row = flag_row(html, "one_click_revoke")
    assert re.findall(r'<td class="(?:on|off)">(ON|OFF)</td>', row) == ["ON", "OFF"]
    assert "0%" in row
    row = flag_row(html, "severity_notify")
    assert re.findall(r'<td class="(?:on|off)">(ON|OFF)</td>', row) == ["OFF", "OFF"]


def test_dashboard_reads_published_store_interface_each_request(app):
    calls = []
    records = []

    def list_revoked():
        calls.append(True)
        return records.copy()

    app.store = SimpleNamespace(list_revoked=list_revoked)
    admin, _ = login(app, "alice")
    assert metric(content(admin), "revoke-count") == "0"
    records.extend([{"revoke_duration_seconds": 10}, {"revoke_duration_seconds": 50}])
    html = content(admin)
    assert metric(html, "revoke-count") == "2"
    assert metric(html, "median-seconds") == "30.00"
    assert "共用 SQLite" in html
    assert len(calls) == 2
