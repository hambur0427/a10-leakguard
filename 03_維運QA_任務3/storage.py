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


class RequestNotFound(Exception):
    pass


class RequestNotPending(Exception):
    pass


class DuplicateRequest(Exception):
    pass


# 舊資料庫升級時補上的欄位（agent 回報的告警才會有值）
_ALERT_EXTRA_COLUMNS = {"source": "TEXT", "location": "TEXT", "hint": "TEXT", "service": "TEXT"}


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
                revoke_duration_seconds REAL,
                source TEXT, location TEXT, hint TEXT)""")
            existing = {r["name"] for r in db.execute("PRAGMA table_info(alerts)")}
            for column, kind in _ALERT_EXTRA_COLUMNS.items():
                if column not in existing:
                    db.execute(f"ALTER TABLE alerts ADD COLUMN {column} {kind}")
            db.execute("""CREATE TABLE IF NOT EXISTS audit (
                id INTEGER PRIMARY KEY, entry TEXT NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS revoke_requests (
                id INTEGER PRIMARY KEY, alert_id INTEGER NOT NULL, agent TEXT NOT NULL,
                reason TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL,
                decided_by TEXT, decided_at TEXT)""")
            db.execute("""CREATE TABLE IF NOT EXISTS notifications (
                id INTEGER PRIMARY KEY, recipient TEXT NOT NULL, kind TEXT NOT NULL,
                alert_id INTEGER, request_id INTEGER, message TEXT NOT NULL,
                created_at TEXT NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS agent_status (
                agent TEXT PRIMARY KEY, suspended INTEGER NOT NULL, reason TEXT,
                changed_by TEXT, changed_at TEXT)""")
            db.execute("""CREATE TABLE IF NOT EXISTS proxy_events (
                id INTEGER PRIMARY KEY, agent TEXT NOT NULL, kind TEXT NOT NULL, at REAL NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS proxy_requests (
                id INTEGER PRIMARY KEY, agent TEXT NOT NULL, service TEXT NOT NULL,
                method TEXT NOT NULL, path TEXT NOT NULL, body TEXT, reason TEXT,
                status TEXT NOT NULL, created_at TEXT NOT NULL, decided_by TEXT, decided_at TEXT,
                upstream_status INTEGER, response TEXT)""")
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

    def get_alert(self, alert_id):
        with self._connection() as db:
            return self._alert(db.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone())

    def list_revoked(self):
        with self._connection() as db:
            return [self._alert(r) for r in db.execute(
                "SELECT * FROM alerts WHERE status = 'revoked' ORDER BY id")]

    def _revoke_locked(self, db, alert_id, user, revoked_at, **audit_extra):
        """在已取得寫入鎖的交易內撤銷一筆告警並寫稽核。"""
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
                                "revoke_duration_seconds": duration, **audit_extra})
        return alert

    def set_alert_service(self, alert_id, service):
        """把告警連到一個外部服務（None 表示取消連結）；撤銷時會停用那個服務。"""
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            cur = db.execute("UPDATE alerts SET service = ? WHERE id = ?", (service, alert_id))
            if cur.rowcount == 0:
                raise AlertNotFound(alert_id)

    def mark_revoked(self, alert_id, user, revoked_at):
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            return self._revoke_locked(db, alert_id, user, revoked_at)

    # ---- agent 回報與撤銷申請 ---------------------------------------------
    def add_reported_alert(self, repo, type_, severity, location, hint, agent, created_at, service=None):
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            cur = db.execute(
                """INSERT INTO alerts (repo, type, severity, status, created_at, source, location, hint, service)
                   VALUES (?, ?, ?, 'open', ?, ?, ?, ?, ?)""",
                (repo, type_, severity, created_at, f"agent:{agent}", location, hint, service))
            alert_id = cur.lastrowid
            entry = {"time": created_at, "user": f"agent:{agent}", "action": "leak_reported",
                     "alert": alert_id, "repo": repo, "severity": severity}
            if service:
                entry["service"] = service
            self._insert_audit(db, entry)
            return self._alert(db.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone())

    @staticmethod
    def _request(row):
        return None if row is None else {k: row[k] for k in row.keys() if row[k] is not None}

    def create_revoke_request(self, alert_id, agent, reason, created_at):
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            alert = self._alert(db.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone())
            if alert is None:
                raise AlertNotFound(alert_id)
            if alert["status"] != "open":
                raise AlreadyRevoked(alert_id)
            if db.execute("SELECT 1 FROM revoke_requests WHERE alert_id = ? AND status = 'pending'",
                          (alert_id,)).fetchone():
                raise DuplicateRequest(alert_id)
            cur = db.execute(
                """INSERT INTO revoke_requests (alert_id, agent, reason, status, created_at)
                   VALUES (?, ?, ?, 'pending', ?)""", (alert_id, agent, reason, created_at))
            self._insert_audit(db, {"time": created_at, "user": f"agent:{agent}", "action": "revoke_requested",
                                    "alert": alert_id, "repo": alert["repo"], "request": cur.lastrowid})
            return self._request(db.execute("SELECT * FROM revoke_requests WHERE id = ?",
                                            (cur.lastrowid,)).fetchone())

    def get_request(self, request_id):
        with self._connection() as db:
            return self._request(db.execute("SELECT * FROM revoke_requests WHERE id = ?",
                                            (request_id,)).fetchone())

    def list_requests(self, status=None):
        with self._connection() as db:
            if status is None:
                rows = db.execute("SELECT * FROM revoke_requests ORDER BY id")
            else:
                rows = db.execute("SELECT * FROM revoke_requests WHERE status = ? ORDER BY id", (status,))
            return [self._request(r) for r in rows]

    def decide_request(self, request_id, user, approve, decided_at):
        """核准（並撤銷）或拒絕一筆申請；兩者在同一個交易內完成。"""
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            req = self._request(db.execute("SELECT * FROM revoke_requests WHERE id = ?",
                                           (request_id,)).fetchone())
            if req is None:
                raise RequestNotFound(request_id)
            if req["status"] != "pending":
                raise RequestNotPending(request_id)
            alert = None
            if approve:
                alert = self._revoke_locked(db, req["alert_id"], user, decided_at,
                                            requested_by=f"agent:{req['agent']}", request=request_id)
            else:
                row = db.execute("SELECT repo FROM alerts WHERE id = ?", (req["alert_id"],)).fetchone()
                self._insert_audit(db, {"time": decided_at.isoformat(), "user": user,
                                        "action": "revoke_request_rejected", "alert": req["alert_id"],
                                        "repo": row["repo"] if row else None, "request": request_id,
                                        "requested_by": f"agent:{req['agent']}"})
            status = "approved" if approve else "rejected"
            db.execute("UPDATE revoke_requests SET status = ?, decided_by = ?, decided_at = ? WHERE id = ?",
                       (status, user, decided_at.isoformat(), request_id))
            req.update(status=status, decided_by=user, decided_at=decided_at.isoformat())
            return req, alert

    # ---- 通知 ---------------------------------------------------------------
    def add_notifications(self, recipients, kind, message, created_at, alert_id=None, request_id=None):
        with self._connection() as db:
            db.executemany(
                """INSERT INTO notifications (recipient, kind, alert_id, request_id, message, created_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                [(r, kind, alert_id, request_id, message, created_at) for r in recipients])

    def get_notifications(self, recipient):
        with self._connection() as db:
            return [self._request(r) for r in db.execute(
                "SELECT * FROM notifications WHERE recipient = ? ORDER BY id DESC", (recipient,))]

    # ---- agent proxy ----------------------------------------------------------
    def is_suspended(self, agent):
        with self._connection() as db:
            row = db.execute("SELECT suspended FROM agent_status WHERE agent = ?", (agent,)).fetchone()
            return bool(row and row["suspended"])

    def agent_statuses(self):
        with self._connection() as db:
            return {r["agent"]: self._request(r) for r in db.execute("SELECT * FROM agent_status")}

    def set_suspended(self, agent, suspended, by, reason, at):
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""INSERT INTO agent_status (agent, suspended, reason, changed_by, changed_at)
                          VALUES (?, ?, ?, ?, ?)
                          ON CONFLICT(agent) DO UPDATE SET suspended = excluded.suspended,
                          reason = excluded.reason, changed_by = excluded.changed_by,
                          changed_at = excluded.changed_at""",
                       (agent, int(suspended), reason, by, at))
            self._insert_audit(db, {"time": at, "user": by, "action": "agent_suspended" if suspended
                                    else "agent_resumed", "agent": agent, "reason": reason})

    def record_event(self, agent, kind, at):
        with self._connection() as db:
            db.execute("INSERT INTO proxy_events (agent, kind, at) VALUES (?, ?, ?)", (agent, kind, at))

    def clear_events(self, agent, kind):
        with self._connection() as db:
            db.execute("DELETE FROM proxy_events WHERE agent = ? AND kind = ?", (agent, kind))

    def count_events(self, agent, kinds, since):
        marks = ",".join("?" for _ in kinds)
        with self._connection() as db:
            return db.execute(f"SELECT COUNT(*) FROM proxy_events WHERE agent = ? AND kind IN ({marks}) AND at >= ?",
                              (agent, *kinds, since)).fetchone()[0]

    def create_proxy_request(self, agent, service, method, path, body, reason, created_at):
        with self._connection() as db:
            cur = db.execute("""INSERT INTO proxy_requests (agent, service, method, path, body, reason,
                                status, created_at) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)""",
                             (agent, service, method, path, body, reason, created_at))
            return self._request(db.execute("SELECT * FROM proxy_requests WHERE id = ?",
                                            (cur.lastrowid,)).fetchone())

    def get_proxy_request(self, request_id):
        with self._connection() as db:
            return self._request(db.execute("SELECT * FROM proxy_requests WHERE id = ?",
                                            (request_id,)).fetchone())

    def list_proxy_requests(self, status=None):
        with self._connection() as db:
            if status is None:
                rows = db.execute("SELECT * FROM proxy_requests ORDER BY id")
            else:
                rows = db.execute("SELECT * FROM proxy_requests WHERE status = ? ORDER BY id", (status,))
            return [self._request(r) for r in rows]

    def claim_proxy_request(self, request_id, user, approve, at):
        """把 pending 改成 approved/rejected；同一筆只會成功一次（避免重複執行）。"""
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            req = self._request(db.execute("SELECT * FROM proxy_requests WHERE id = ?",
                                           (request_id,)).fetchone())
            if req is None:
                raise RequestNotFound(request_id)
            if req["status"] != "pending":
                raise RequestNotPending(request_id)
            status = "approved" if approve else "rejected"
            db.execute("UPDATE proxy_requests SET status = ?, decided_by = ?, decided_at = ? WHERE id = ?",
                       (status, user, at, request_id))
            req.update(status=status, decided_by=user, decided_at=at)
            return req

    def finish_proxy_request(self, request_id, upstream_status, response):
        with self._connection() as db:
            db.execute("UPDATE proxy_requests SET upstream_status = ?, response = ?, body = NULL WHERE id = ?",
                       (upstream_status, response, request_id))

    @staticmethod
    def _insert_audit(db, entry):
        db.execute("INSERT INTO audit (entry) VALUES (?)", (json.dumps(entry, ensure_ascii=False),))

    def append_audit(self, entry):
        with self._connection() as db:
            self._insert_audit(db, entry)

    def get_audit(self):
        with self._connection() as db:
            return [json.loads(r["entry"]) for r in db.execute("SELECT entry FROM audit ORDER BY id")]
