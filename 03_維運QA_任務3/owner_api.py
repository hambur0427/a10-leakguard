"""Owner API：讓 repo owner 在 Duet（透過 MCP）裡同意或拒絕 agent 的申請。

- 用 owner token 驗證（LEAKGUARD_OWNER_TOKENS="bob:<token>,alice:<token>"），只存雜湊
- 和網頁按鈕走同一套檢查（開關、角色、擁有者、只能決定一次）
- 稽核與通知會註明「在 Duet 中」決定

MCP server 只在使用者於 Duet 的確認視窗選了同意或拒絕之後，才會呼叫這裡。
"""
import hashlib
import hmac

from flask import abort, jsonify, request


def parse_owner_tokens(raw, users):
    hashes = {}
    for pair in (raw or "").split(","):
        name, _, token = pair.strip().partition(":")
        if name in users and users[name]["role"] in ("repo_owner", "admin") and token:
            hashes[name] = hashlib.sha256(token.encode()).hexdigest()
    return hashes


def register_owner_api(app, users, log, visible_alerts, pending_revokes_for, proxy_pending_for,
                       decide_revoke, decide_proxy, services_pending_for=None, decide_service=None):
    def current_owner():
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            abort(401)
        digest = hashlib.sha256(auth[7:].encode()).hexdigest()
        for name, expected in app.config["OWNER_TOKEN_HASHES"].items():
            if hmac.compare_digest(digest, expected):
                return name, users[name]
        abort(401)

    @app.get("/api/owner/approvals")
    def owner_approvals():
        name, info = current_owner()
        alerts = {a["id"]: a for a in visible_alerts(name, info)}
        revokes = [{"kind": "revoke", "id": r["id"], "agent": r["agent"], "reason": r["reason"],
                    "alert_id": r["alert_id"], "repo": alerts[r["alert_id"]]["repo"],
                    "type": alerts[r["alert_id"]]["type"], "severity": alerts[r["alert_id"]]["severity"]}
                   for r in pending_revokes_for(name, info)]
        proxies = [{"kind": "proxy", "id": r["id"], "agent": r["agent"], "reason": r["reason"],
                    "service": r["service"], "method": r["method"], "path": r["path"]}
                   for r in proxy_pending_for(name, info)]
        # agent 提出的服務只在呼叫端說要（?include=service）時列出，舊版 MCP server 不受影響
        services = []
        if services_pending_for and "service" in request.args.get("include", "").split(","):
            services = services_pending_for(name, info)
        return jsonify(revokes + proxies + services)

    @app.post("/api/owner/approvals/<kind>/<int:request_id>")
    def owner_decide(kind, request_id):
        name, info = current_owner()
        body = request.get_json(silent=True)
        if not isinstance(body, dict) or body.get("decision") not in ("approve", "reject"):
            abort(400)
        approve = body["decision"] == "approve"
        if kind == "revoke":
            return jsonify(decide_revoke(name, info, request_id, approve, via="mcp"))
        if kind == "proxy":
            return jsonify(decide_proxy(name, info, request_id, approve, via="mcp"))
        if kind == "service" and decide_service:
            return jsonify(decide_service(name, info, request_id, approve, via="mcp"))
        abort(404)
