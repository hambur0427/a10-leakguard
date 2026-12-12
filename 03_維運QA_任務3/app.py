"""LeakGuard 範例：兩個功能放在開關後面，並在伺服器端檢查權限。

這是示範用的最小版本：
- 帳號密碼登入（bcrypt 雜湊、連續失敗鎖定，見 auth.py）；/login/<使用者> 只在開發旗標下存在
- 告警、撤銷與稽核存入同機共用 SQLite
- SECRET_KEY 從環境變數讀取，不寫在程式碼裡
- AI agent 透過 /api/agent/*（或 mcp_server.py）回報外洩、申請撤銷；
  撤銷必須由 repo owner 在網頁上核准，並通知 owner（見 agents.py）
"""
import os
import secrets
from datetime import datetime, timezone
from statistics import median

from flask import Flask, abort, jsonify, redirect, render_template, request, session

import flags
from flags_page import register_flags_page
from auth import register_auth, safe_next
from agents import parse_agent_tokens, post_webhook, register_agent_api
from dashboard import register_dashboard
from owner_api import parse_owner_tokens, register_owner_api
from service_registry import ServiceRegistry
from service_proposals import register_service_proposals
from services_page import register_services_page
from proxy import POLICIES, http_forward, register_proxy, service_keys_from_env
from storage import SQLiteStore, AlertNotFound, AlreadyRevoked, RequestNotFound, RequestNotPending

# ---- 示範資料 ----------------------------------------------------------
USERS = {
    "alice": {"role": "admin", "repos": []},
    "bob": {"role": "repo_owner", "repos": ["team/api"]},
    "chen": {"role": "repo_owner", "repos": ["team/web"]},
    "dana": {"role": "member", "repos": []},
}

# 嚴重度 → 通知管道（severity_notify = ON 時）
CHANNEL_BY_SEVERITY = {"high": "即時（Email＋推播）", "medium": "每日摘要", "low": "每週摘要"}
CHANNEL_WHEN_OFF = "即時（Email＋推播）"  # 開關 OFF：全部一視同仁


def seed_alerts():
    created_at = datetime.now(timezone.utc).isoformat()
    alerts = [
        {"id": 1, "repo": "team/api", "type": "雲端管理金鑰", "severity": "high", "status": "open"},
        {"id": 2, "repo": "team/api", "type": "第三方 API token", "severity": "medium", "status": "open"},
        {"id": 3, "repo": "team/api", "type": "測試用 token", "severity": "low", "status": "open"},
        {"id": 4, "repo": "team/web", "type": "資料庫密碼", "severity": "high", "status": "open"},
        {"id": 5, "repo": "team/web", "type": "第三方 API token", "severity": "medium", "status": "open"},
    ]
    for alert in alerts:
        alert["created_at"] = created_at
    return alerts


def channel_for(severity, severity_notify_on):
    if not severity_notify_on:
        return CHANNEL_WHEN_OFF
    return CHANNEL_BY_SEVERITY.get(severity, CHANNEL_WHEN_OFF)


SERVICE_NOTES = {
    "disabled": "LeakGuard 已停用服務 {s}，agent 立刻不能再用這把 key",
    "already": "服務 {s} 原本就是停用狀態",
    "not_allowed": "服務 {s} 不是你管理的，請它的擁有者到服務頁停用",
    "missing": "連結的服務 {s} 已不存在",
}


def rotation_checklist(alert, service_result=None):
    """撤銷後產生的輪替清單；service_result 是撤銷時對連結服務做了什麼。"""
    steps = [f"已在發行方撤銷：{alert['type']}（{alert['repo']}）"]
    if service_result and service_result[1] in SERVICE_NOTES:
        steps.append(SERVICE_NOTES[service_result[1]].format(s=service_result[0]))
    steps += [
        "產生新的金鑰並存入 GitHub Secrets（不要放進程式碼）",
        "更新使用此金鑰的部署與 CI 設定",
        "從 git 歷史移除舊金鑰，或確認舊金鑰已完全失效",
        "檢查撤銷前後的存取紀錄，確認未被濫用",
    ]
    return [f"{i}. {s}" for i, s in enumerate(steps, 1)]


def create_app(secret_key=None, database_path=None, agent_tokens=None, notify_hook=None,
               service_keys=None, forwarder=None, owner_tokens=None, services_path=None,
               dev_login=None, auth_dir=None):
    app = Flask(__name__)
    key = secret_key or os.environ.get("SECRET_KEY")
    if not key:
        # 沒設定就產生隨機值（重啟後 session 失效），絕不使用寫死的預設值
        key = secrets.token_hex(32)
    app.config.update(
        SECRET_KEY=key,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    )
    app.config["DATABASE_PATH"] = database_path or os.environ.get("LEAKGUARD_DB_PATH") or os.path.join(
        app.root_path, "instance", "leakguard.sqlite3")
    app.store = SQLiteStore(app.config["DATABASE_PATH"], seed_alerts)
    # agent token 只從環境變數或測試參數讀入，記憶體裡也只留雜湊
    app.config["AGENT_TOKEN_HASHES"] = parse_agent_tokens(
        agent_tokens if agent_tokens is not None else os.environ.get("LEAKGUARD_AGENT_TOKENS"))
    app.config["NOTIFY_WEBHOOK_URL"] = os.environ.get("LEAKGUARD_NOTIFY_WEBHOOK")
    app.notify_hook = notify_hook or post_webhook
    # 代理用的真 key：只從環境變數（或測試參數）讀入，不會出現在任何回應裡
    app.config["SERVICE_KEYS"] = service_keys if service_keys is not None else service_keys_from_env()
    app.http_forward = forwarder or http_forward
    # 擁有者在網頁新增的服務與 key：存在 repo 以外（預設 ~/.leakguard/services.json）
    app.registry = ServiceRegistry(services_path)

    def can_manage_service(name, info, svc):
        return info["role"] == "admin" or svc.get("owner") == name

    def disable_linked_service(alert, name, info, via):
        """撤銷告警時停用連結的服務；回傳 (服務名稱, 結果) 或 None（沒有連結）。"""
        service = alert.get("service")
        if not service:
            return None
        svc = app.registry.all().get(service)
        if svc is None:
            result = "missing"
        elif not can_manage_service(name, info, svc):
            result = "not_allowed"
        elif not svc.get("enabled"):
            result = "already"
        else:
            app.registry.set_enabled(service, False)
            result = "disabled"
        log(name, "service_disabled" if result == "disabled" else "service_disable_skipped",
            service=service, alert=alert["id"], reason="revoke", via=via,
            **({} if result == "disabled" else {"result": result}))
        return service, result
    # owner token：讓 owner 在 Duet（MCP）裡核准或拒絕；只存雜湊
    app.config["OWNER_TOKEN_HASHES"] = parse_owner_tokens(
        owner_tokens if owner_tokens is not None else os.environ.get("LEAKGUARD_OWNER_TOKENS"), USERS)

    # ---- 輔助函式 -------------------------------------------------------
    def current_user():
        name = session.get("user")
        if name not in USERS:
            # 瀏覽器開頁面時導向登入頁；API 呼叫仍回 401
            if request.method == "GET" and "text/html" in request.headers.get("Accept", ""):
                abort(redirect("/login?next=" + safe_next(request.path)))
            abort(401)
        return name, USERS[name]

    def check_csrf():
        token = request.form.get("csrf") or request.headers.get("X-CSRF-Token")
        if not token or token != session.get("csrf"):
            abort(403)

    def log(user, action, **kw):
        app.store.append_audit(
            {"time": datetime.now(timezone.utc).isoformat(), "user": user, "action": action, **kw}
        )

    def visible_alerts(name, info):
        if info["role"] == "admin":
            return app.store.get_alerts()
        return [a for a in app.store.get_alerts() if a["repo"] in info["repos"]]

    def pending_revokes_for(name, info):
        if info["role"] not in ("repo_owner", "admin"):
            return []
        visible_ids = {a["id"] for a in visible_alerts(name, info)}
        return [r for r in app.store.list_requests("pending") if r["alert_id"] in visible_ids]

    # ---- 路由 -----------------------------------------------------------
    # 登入、登出；開發用的 /login/<使用者> 預設關閉（LEAKGUARD_DEV_LOGIN=1 才打開）
    if dev_login is None:
        dev_login = os.environ.get("LEAKGUARD_DEV_LOGIN") == "1"
    register_auth(app, USERS, log, check_csrf, dev_login=dev_login, auth_dir=auth_dir)
    # 功能開關管理頁 /flags；與下面的 JSON API 共用 change_flag（寫回 flags.json + 稽核紀錄含前後值）
    change_flag = register_flags_page(app, current_user, check_csrf, log)

    @app.get("/")
    def home():
        return redirect("/alerts" if session.get("user") in USERS else "/login")

    @app.get("/alerts")
    def alerts_page():
        name, info = current_user()
        revoke_on = flags.is_on("one_click_revoke", name)
        notify_on = flags.is_on("severity_notify", name)
        items = visible_alerts(name, info)
        owned = set(info["repos"]) | ({a["repo"] for a in items} if info["role"] == "admin" else set())
        pending = pending_revokes_for(name, info)
        return render_template(
            "alerts.html", nav="alerts", alert_map={a["id"]: a for a in items},
            user=name, role=info["role"], alerts=items, owned=owned,
            revoke_on=revoke_on, notify_on=notify_on, csrf=session["csrf"],
            flag_rows=app.flag_rows(name),
            inbox=app.store.get_notifications(name), pending=pending,
            proxy_pending=proxy_pending_for(name, info) if info["role"] in ("repo_owner", "admin") else [],
            agents=sorted(POLICIES), agent_status=app.store.agent_statuses(),
            channels={a["id"]: channel_for(a["severity"], notify_on) for a in items},
            link_services=sorted(n for n, s in app.registry.all().items() if can_manage_service(name, info, s)),
        )

    @app.post("/alerts/<int:alert_id>/service")
    def link_alert_service(alert_id):
        """把告警連到外部服務（空白表示取消）；只有 repo 擁有者或管理員，且只能連自己管理的服務。"""
        name, info = current_user()
        check_csrf()
        if info["role"] not in ("repo_owner", "admin"):
            log(name, "alert_link_denied", reason="role", alert=alert_id)
            abort(403)
        alert = app.store.get_alert(alert_id)
        if alert is None:
            abort(404)
        if info["role"] != "admin" and alert["repo"] not in info["repos"]:
            log(name, "alert_link_denied", reason="not_owner", alert=alert_id)
            abort(403)
        service = (request.form.get("service") or "").strip().lower() or None
        if service is not None:
            svc = app.registry.all().get(service)
            if svc is None:
                abort(400)
            if not can_manage_service(name, info, svc):
                log(name, "alert_link_denied", reason="service_not_owned", alert=alert_id, service=service)
                abort(403)
        app.store.set_alert_service(alert_id, service)
        log(name, "alert_service_linked", alert=alert_id, service=service, before=alert.get("service"))
        return redirect("/alerts", code=303)

    @app.get("/api/notifications")
    def notifications():
        name, info = current_user()
        notify_on = flags.is_on("severity_notify", name)
        return jsonify([
            {"id": a["id"], "severity": a["severity"], "channel": channel_for(a["severity"], notify_on)}
            for a in visible_alerts(name, info)
        ])

    @app.post("/alerts/<int:alert_id>/revoke")
    def revoke(alert_id):
        # 檢查順序：①登入 ②CSRF ③開關 ④角色 ⑤擁有者（任一失敗即在伺服器端拒絕）
        name, info = current_user()
        check_csrf()
        if not flags.is_on("one_click_revoke", name):
            log(name, "revoke_denied", reason="flag_off", alert=alert_id)
            abort(404)  # 開關 OFF：假裝這個功能不存在
        if info["role"] not in ("repo_owner", "admin"):
            log(name, "revoke_denied", reason="role", alert=alert_id)
            abort(403)
        alert = app.store.get_alert(alert_id)
        if alert is None:
            abort(404)
        if info["role"] != "admin" and alert["repo"] not in info["repos"]:
            log(name, "revoke_denied", reason="not_owner", alert=alert_id)
            abort(403)
        try:
            alert = app.store.mark_revoked(alert_id, name, datetime.now(timezone.utc))
        except AlertNotFound:
            abort(404)
        except AlreadyRevoked:
            abort(409)
        service_result = disable_linked_service(alert, name, info, via="web")
        return jsonify(ok=True, alert=alert_id, service=service_result and dict(zip(("name", "result"), service_result)),
                       checklist=rotation_checklist(alert, service_result))

    @app.get("/api/inbox")
    def inbox():
        name, _ = current_user()
        return jsonify(app.store.get_notifications(name))

    def decide(request_id, approve):
        # 網頁：①登入 ②CSRF，之後與 Duet 走同一套檢查
        name, info = current_user()
        check_csrf()
        return jsonify(decide_revoke(name, info, request_id, approve, via="web"))

    def decide_revoke(name, info, request_id, approve, via):
        # 與一鍵撤銷相同的伺服器端檢查：③開關 ④角色 ⑤擁有者
        if not flags.is_on("one_click_revoke", name):
            log(name, "request_decision_denied", reason="flag_off", request=request_id)
            abort(404)
        if info["role"] not in ("repo_owner", "admin"):
            log(name, "request_decision_denied", reason="role", request=request_id)
            abort(403)
        req = app.store.get_request(request_id)
        if req is None:
            abort(404)
        alert = app.store.get_alert(req["alert_id"])
        if alert is None:
            abort(404)
        if info["role"] != "admin" and alert["repo"] not in info["repos"]:
            log(name, "request_decision_denied", reason="not_owner", request=request_id)
            abort(403)
        try:
            req, revoked = app.store.decide_request(request_id, name, approve, datetime.now(timezone.utc))
        except RequestNotFound:
            abort(404)
        except (RequestNotPending, AlreadyRevoked):
            abort(409)
        verb = "核准並撤銷" if approve else "拒絕"
        where = "（在 Duet 中）" if via == "mcp" else ""
        log(name, "request_" + req["status"], request=request_id, via=via)
        notify(alert["repo"], "revoke_" + req["status"],
               f"{name}{where}{verb}了 {req['agent']} 對 #{alert['id']} 的撤銷申請",
               alert_id=alert["id"], request_id=request_id)
        if approve:
            service_result = disable_linked_service(revoked, name, info, via=via)
            return {"ok": True, "request": req, "checklist": rotation_checklist(revoked, service_result),
                    "service": service_result and dict(zip(("name", "result"), service_result))}
        return {"ok": True, "request": req}

    @app.post("/revoke-requests/<int:request_id>/approve")
    def approve_request(request_id):
        return decide(request_id, True)

    @app.post("/revoke-requests/<int:request_id>/reject")
    def reject_request(request_id):
        return decide(request_id, False)

    @app.post("/admin/flags/<flag>")
    def admin_flag(flag):
        name, info = current_user()
        check_csrf()
        if info["role"] != "admin":
            log(name, "flag_denied", flag=flag)
            abort(403)
        if flag not in flags.load_flags():
            abort(404)
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            abort(400)
        if "rollout" in body and body["rollout"] is None:
            abort(400)
        try:
            result = change_flag(name, flag, enabled=body.get("enabled"), rollout=body.get("rollout"), via="api")
        except (ValueError, TypeError, OverflowError):
            abort(400)
        return jsonify(ok=True, flag=flag, **result)

    @app.get("/admin/metrics")
    def metrics():
        _, info = current_user()
        if info["role"] != "admin":
            abort(403)
        durations = [a["revoke_duration_seconds"] for a in app.store.list_revoked()]
        return jsonify(
            revoke_count=len(durations),
            median_revoke_duration_seconds=median(durations) if durations else None,
        )

    @app.get("/admin/audit")
    def audit():
        name, info = current_user()
        if info["role"] != "admin":
            abort(403)
        return jsonify(app.store.get_audit())

    notify, notify_users, current_agent = register_agent_api(app, USERS, log, rotation_checklist)
    proxy_pending_for, decide_proxy = register_proxy(app, USERS, log, current_agent, notify_users,
                                                     current_user, check_csrf)
    # agent 提出的服務：擁有者在服務頁或 Duet 核准，核准後自動測試連線
    services_pending_for, decide_service = register_service_proposals(app, USERS, log, current_agent, notify_users,
                                                                      current_user, check_csrf)
    app.pending_services = services_pending_for
    register_owner_api(app, USERS, log, visible_alerts, pending_revokes_for, proxy_pending_for,
                       decide_revoke, decide_proxy, services_pending_for, decide_service)
    register_services_page(app, current_user, check_csrf, log)
    register_dashboard(app, current_user)
    return app


if __name__ == "__main__":
    create_app().run(debug=False)
