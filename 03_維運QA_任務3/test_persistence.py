"""Persistence, worker consistency and transactional failure regression checks."""
import os
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Barrier

import pytest

from app import create_app, seed_alerts
from storage import SQLiteStore
from test_leakguard import app, login, post_revoke


def test_restart_preserves_alerts_created_at_audit_and_conflict(app):
    before = app.store.get_alerts()
    client, token = login(app, "bob")
    assert post_revoke(client, token, 1).status_code == 200
    assert post_revoke(client, token, 4).status_code == 403
    expected = app.store.get_alerts()
    audit = app.store.get_audit()
    restarted = create_app(secret_key="restart", database_path=app.store.path)
    assert restarted.store.get_alerts() == expected
    assert [a["created_at"] for a in expected] == [a["created_at"] for a in before]
    assert restarted.store.get_audit() == audit
    client, token = login(restarted, "bob")
    assert post_revoke(client, token, 1).status_code == 409
    assert restarted.store.get_audit() == audit


def test_metrics_recomputed_in_existing_worker_and_after_restart(app):
    worker = create_app(secret_key="worker", database_path=app.store.path)
    base = datetime(2026, 12, 1, tzinfo=timezone.utc)
    with sqlite3.connect(app.store.path) as db:
        db.execute("UPDATE alerts SET created_at = ?", (base.isoformat(),))
    for alert_id, seconds in [(1, 10), (2, 100), (3, 30), (4, 50)]:
        app.store.mark_revoked(alert_id, "alice", base + timedelta(seconds=seconds))
    for instance in (app, worker, create_app(database_path=app.store.path)):
        client, _ = login(instance, "alice")
        assert client.get("/admin/metrics").get_json() == {
            "revoke_count": 4, "median_revoke_duration_seconds": 40,
        }
        assert instance.store.get_alert(4)["status"] == "revoked"
        assert len(instance.store.get_audit()) == 4


def test_simultaneous_worker_requests_have_one_success_and_one_audit(app):
    worker = create_app(secret_key="worker", database_path=app.store.path)
    barrier = Barrier(2)

    def revoke(instance):
        client, token = login(instance, "bob")
        barrier.wait(timeout=5)
        return post_revoke(client, token, 1).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(revoke, (app, worker))) == [200, 409]
    assert len(app.store.list_revoked()) == 1
    assert len(app.store.get_audit()) == 1


def test_success_audit_failure_rolls_back_revoke(app):
    with sqlite3.connect(app.store.path) as db:
        db.execute("""CREATE TRIGGER fail_audit BEFORE INSERT ON audit
                      BEGIN SELECT RAISE(ABORT, 'simulated audit failure'); END""")
    with pytest.raises(sqlite3.IntegrityError):
        app.store.mark_revoked(1, "bob", datetime.now(timezone.utc))
    assert app.store.get_alert(1)["status"] == "open"
    assert app.store.get_audit() == []


def test_only_empty_alert_table_is_seeded(app):
    def must_not_seed():
        raise AssertionError("existing data must not be reseeded")

    SQLiteStore(app.store.path, must_not_seed)
    with sqlite3.connect(app.store.path) as db:
        db.execute("DELETE FROM alerts WHERE id != 1")
    assert len(SQLiteStore(app.store.path, must_not_seed).get_alerts()) == 1
    with sqlite3.connect(app.store.path) as db:
        db.execute("DELETE FROM alerts")
    assert len(create_app(database_path=app.store.path).store.get_alerts()) == 5


def test_new_process_reads_committed_data_without_seeding(app):
    app.store.mark_revoked(1, "bob", datetime.now(timezone.utc))
    script = """
import sys
from storage import SQLiteStore
store = SQLiteStore(sys.argv[1], lambda: (_ for _ in ()).throw(AssertionError('reseed')))
assert store.get_alert(1)['status'] == 'revoked'
assert len(store.get_audit()) == 1
assert len(store.get_alerts()) == 5
"""
    subprocess.run([sys.executable, "-c", script, app.store.path],
                   cwd=os.path.dirname(__file__), check=True, timeout=15)


def test_query_snapshots_cannot_mutate_persisted_data_or_metrics(app):
    app.store.mark_revoked(1, "bob", datetime.now(timezone.utc))
    expected_alerts = app.store.get_alerts()
    expected_revoked = app.store.list_revoked()
    expected_audit = app.store.get_audit()
    admin, _ = login(app, "alice")
    expected_metrics = admin.get("/admin/metrics").get_json()

    snapshots = (app.store.get_alerts()[0], app.store.get_alert(1),
                 app.store.list_revoked()[0])
    for snapshot in snapshots:
        snapshot.update(status="open", created_at="changed", revoke_duration_seconds=9999)
        assert app.store.get_alerts() == expected_alerts
        assert app.store.get_alert(1) == expected_alerts[0]
        assert app.store.list_revoked() == expected_revoked
        assert app.store.get_audit() == expected_audit
        assert admin.get("/admin/metrics").get_json() == expected_metrics


def test_concurrent_initialization_seeds_new_database_once(tmp_path):
    path = tmp_path / "new" / "shared.sqlite3"
    assert not path.exists()
    barrier = Barrier(2)
    seed_calls = []

    def start_worker(index):
        def seed():
            seed_calls.append(index)
            alerts = seed_alerts()
            for alert in alerts:
                alert["created_at"] = datetime(2026, 12, index + 1, tzinfo=timezone.utc).isoformat()
            return alerts

        barrier.wait(timeout=5)
        return SQLiteStore(path, seed).get_alerts()

    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = list(pool.map(start_worker, (0, 1)))
    assert len(seed_calls) == 1
    assert first == second
    assert len(first) == 5
    assert [a["id"] for a in first] == [1, 2, 3, 4, 5]
    expected_time = datetime(2026, 12, seed_calls[0] + 1, tzinfo=timezone.utc).isoformat()
    assert {a["created_at"] for a in first} == {expected_time}
