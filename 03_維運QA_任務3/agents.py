"""讓 AI agent（例如透過 MCP）操作 LeakGuard 的 API。

安全原則：
- 每個 agent 用自己的 bearer token，只存 SHA-256 雜湊，用常數時間比對
- agent 只能看到、回報、申請自己範圍內 repo 的告警
- agent 只能「申請」撤銷；必須由 repo owner 在網頁上核准才會執行
- agent 回報外洩時只收末四碼，看起來像完整金鑰的內容一律拒收
- 回報與申請都會通知 repo owner（站內通知，可選 webhook）
"""
import hashlib
import hmac
import json
import os
import re
import urllib.request
from datetime import datetime, timezone

from flask import abort, jsonify, request

from storage import AlertNotFound, AlreadyRevoked, DuplicateRequest

# agent 的身分與可操作範圍（token 不寫在這裡，從環境變數讀）
AGENTS = {
    "duet-bot": {"repos": ["team/api"]},
    "ops-agent": {"repos": ["team/api", "team/web"]},
}

SEVERITIES = ("high", "medium", "low")
_SECRET_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),                     # AWS access key ID
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),           # GitHub tokens
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"xox[abpr]-[A-Za-z0-9-]{10,}"),          # Slack
    re.compile(r"sk-[A-Za-z0-9_-]{20,}"),                # 常見 API key 前綴
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"[A-Za-z0-9_\-+=]{32,}"),                # 任何很長、沒有分隔的隨機字串
]


def looks_like_secret(text):
    return any(p.search(text) for p in _SECRET_PATTERNS)


def parse_agent_tokens(raw):
    """LEAKGUARD_AGENT_TOKENS 格式：name:token,name:token → {name: sha256(token)}。"""
    hashed = {}
    for part in (raw or "").split(","):
        name, sep, token = part.strip().partition(":")
        if sep and name in AGENTS and token:
            hashed[name] = hashlib.sha256(token.encode()).hexdigest()
    return hashed


def post_webhook(url, payload, timeout=3):
    """把通知送到外部 webhook（例如 Slack 相容的 incoming webhook）。只允許 https。"""
    if not url or not url.startswith("https://"):
        return False
    data = json.dumps(payload, ensure_ascii=False).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout):  # noqa: S310 - URL 來自部署設定，非使用者輸入
            return True
    except OSError:
        return False


def register_agent_api(app, users, log, rotation_checklist):
    hashed_tokens = app.config["AGENT_TOKEN_HASHES"]

    def now():
        return datetime.now(timezone.utc)

    def current_agent():
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            abort(401)
        digest = hashlib.sha256(header[len("Bearer "):].encode()).hexdigest()
        for name, expected in hashed_tokens.items():
            if hmac.compare_digest(digest, expected):
                if app.store.is_suspended(name):
                    abort(403)  # 被暫停的 agent 什麼都不能做
                return name, AGENTS[name]
        abort(401)

    def owners_of(repo):
        owners = [u for u, info in users.items() if info["role"] == "repo_owner" and repo in info["repos"]]
        return owners or [u for u, info in users.items() if info["role"] == "admin"]

    def notify_users(recipients, kind, message, alert_id=None, request_id=None, repo=None):
        app.store.add_notifications(recipients, kind, message, now().isoformat(),
                                    alert_id=alert_id, request_id=request_id)
        app.notify_hook(app.config.get("NOTIFY_WEBHOOK_URL"),
                        {"text": f"[LeakGuard] {message}", "kind": kind, "repo": repo,
                         "alert": alert_id, "request": request_id, "recipients": recipients})

    def notify(repo, kind, message, alert_id=None, request_id=None):
        notify_users(owners_of(repo), kind, message, alert_id=alert_id, request_id=request_id, repo=repo)

    def scoped_alert(agent, scope, alert_id):
        alert = app.store.get_alert(alert_id)
        if alert is None or alert["repo"] not in scope["repos"]:
            log(f"agent:{agent}", "agent_denied", reason="out_of_scope", alert=alert_id)
            abort(404)  # 範圍外的告警假裝不存在
        return alert

    def pending_by_alert():
        return {r["alert_id"]: r["id"] for r in app.store.list_requests("pending")}

    def public(alert, pending):
        out = {k: alert[k] for k in ("id", "repo", "type", "severity", "status", "created_at",
                                     "source", "location", "hint", "service") if k in alert}
        if alert["id"] in pending:
            out["pending_request"] = pending[alert["id"]]
        return out

    @app.get("/api/agent/alerts")
    def agent_list_alerts():
        agent, scope = current_agent()
        pending = pending_by_alert()
        return jsonify([public(a, pending) for a in app.store.get_alerts() if a["repo"] in scope["repos"]])

    @app.get("/api/agent/alerts/<int:alert_id>")
    def agent_get_alert(alert_id):
        agent, scope = current_agent()
        alert = scoped_alert(agent, scope, alert_id)
        return jsonify(alert=public(alert, pending_by_alert()), rotation_checklist=rotation_checklist(alert))

    @app.post("/api/agent/leaks")
    def agent_report_leak():
        agent, scope = current_agent()
        body = request.get_json(silent=True)
        if not isinstance(body, dict) or set(body) - {"repo", "type", "severity", "location", "last4", "service"}:
            abort(400)
        repo, type_, severity = body.get("repo"), body.get("type"), body.get("severity")
        location, last4 = body.get("location", ""), body.get("last4", "")
        service = body.get("service", "")
        if not all(isinstance(v, str) for v in (repo, type_, severity, location, last4, service)):
            abort(400)
        service = service.strip().lower() or None
        if service is not None:
            svc = app.registry.all().get(service)
            if svc is None or agent not in svc.get("agents", []):   # 只能連自己能用的服務
                return jsonify(error="unknown service; use a name from list_services"), 400
        if severity not in SEVERITIES or not 0 < len(type_) <= 60 or len(location) > 200:
            abort(400)
        if last4 and re.fullmatch(r"[A-Za-z0-9]{4}", last4) is None:
            abort(400)
        if looks_like_secret(type_) or looks_like_secret(location):
            log(f"agent:{agent}", "agent_denied", reason="secret_in_report", repo=repo)
            abort(422)  # 不收完整金鑰：只能回報位置與末四碼
        if repo not in scope["repos"]:
            log(f"agent:{agent}", "agent_denied", reason="out_of_scope", repo=repo)
            abort(403)
        alert = app.store.add_reported_alert(repo, type_, severity, location or None,
                                             f"…{last4}" if last4 else None, agent, now().isoformat(),
                                             service=service)
        notify(repo, "leak_reported",
               f"{agent} 回報 {repo} 有外洩（{type_}，{severity}），告警 #{alert['id']}",
               alert_id=alert["id"])
        return jsonify(ok=True, alert=public(alert, {})), 201

    @app.post("/api/agent/alerts/<int:alert_id>/revoke-requests")
    def agent_request_revoke(alert_id):
        agent, scope = current_agent()
        alert = scoped_alert(agent, scope, alert_id)
        body = request.get_json(silent=True)
        reason = body.get("reason", "") if isinstance(body, dict) else None
        if not isinstance(reason, str) or not 0 < len(reason) <= 300:
            abort(400)
        try:
            req = app.store.create_revoke_request(alert_id, agent, reason, now().isoformat())
        except AlertNotFound:
            abort(404)
        except (AlreadyRevoked, DuplicateRequest):
            abort(409)
        notify(alert["repo"], "revoke_requested",
               f"{agent} 申請撤銷 #{alert_id}（{alert['type']}）：{reason}；請到 LeakGuard 核准或拒絕",
               alert_id=alert_id, request_id=req["id"])
        # 202：已受理，但要等人核准才會撤銷
        return jsonify(ok=True, request=req, note="needs approval by a repo owner"), 202

    @app.get("/api/agent/revoke-requests/<int:request_id>")
    def agent_get_request(request_id):
        agent, scope = current_agent()
        req = app.store.get_request(request_id)
        if req is None or req["agent"] != agent:
            abort(404)
        return jsonify(request=req)

    return notify, notify_users, current_agent
