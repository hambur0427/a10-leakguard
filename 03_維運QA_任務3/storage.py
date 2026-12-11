"""SQLite storage shared by workers on one host; each operation owns its connection."""
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path


class AlertNotFound(Exception):
    pass


class AlreadyRevoked(Exception):
    pass


class SQLiteStore:
    def __init__(self, path, seed_factory):
        self.path = str(Path(path).resolve())
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY, repo TEXT NOT NULL, type TEXT NOT NULL,
                severity TEXT NOT NULL, status TEXT NOT NULL,
                created_at TEXT NOT NULL, revoked_at TEXT,
                revoke_duration_seconds REAL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS audit (
                id INTEGER PRIMARY KEY, entry TEXT NOT NULL)""")
            if db.execute("SELECT 1 FROM alerts LIMIT 1").fetchone() is None:
                db.executemany(
                    """INSERT INTO alerts (id, repo, type, severity, status, created_at)
                       VALUES (:id, :repo, :type, :severity, :status, :created_at)""",
                    seed_factory(),
                )

    @contextmanager
    def _connection(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    @staticmethod
    def _alert(row):
        if row is None:
            return None
        return {k: row[k] for k in row.keys() if row[k] is not None}

    def get_alerts(self):
        with self._connection() as db:
            return [self._alert(r) for r in db.execute("SELECT * FROM alerts ORDER BY id")]

    def search_alerts(self, keyword):
        with self._connection() as db:
            sql = "SELECT * FROM alerts WHERE repo LIKE ? ORDER BY id"
            pattern = f"%{keyword}%"
            return [self._alert(r) for r in db.execute(sql, (pattern,))]

    def get_alert(self, alert_id):
        with self._connection() as db:
            return self._alert(db.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone())

    def list_revoked(self):
        with self._connection() as db:
            return [self._alert(r) for r in db.execute(
                "SELECT * FROM alerts WHERE status = 'revoked' ORDER BY id")]

    def mark_revoked(self, alert_id, user, revoked_at):
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            alert = self._alert(db.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone())
            if alert is None:
                raise AlertNotFound(alert_id)
            if alert["status"] != "open":
                raise AlreadyRevoked(alert_id)
            duration = (revoked_at - datetime.fromisoformat(alert["created_at"])).total_seconds()
            alert.update(status="revoked", revoked_at=revoked_at.isoformat(),
                         revoke_duration_seconds=duration)
            db.execute("""UPDATE alerts SET status = 'revoked', revoked_at = ?,
                          revoke_duration_seconds = ? WHERE id = ?""",
                       (alert["revoked_at"], duration, alert_id))
            self._insert_audit(db, {"time": alert["revoked_at"], "user": user, "action": "revoke",
                                    "alert": alert_id, "repo": alert["repo"],
                                    "revoke_duration_seconds": duration})
            return alert

    @staticmethod
    def _insert_audit(db, entry):
        db.execute("INSERT INTO audit (entry) VALUES (?)", (json.dumps(entry, ensure_ascii=False),))

    def append_audit(self, entry):
        with self._connection() as db:
            self._insert_audit(db, entry)

    def get_audit(self):
        with self._connection() as db:
            return [json.loads(r["entry"]) for r in db.execute("SELECT entry FROM audit ORDER BY id")]
