"""Agent 憑證代理：agent 不持有真正的 API key，請求經過 LeakGuard 補上 key 再轉送。

流程：agent →（自己的 agent token）→ POST /api/agent/proxy →（檢查政策、補上真 key、寫稽核）→ 外部服務

安全原則：
- agent 只指定「服務名稱 + 路徑」，上游網址由 LeakGuard 登記，路徑不能跳到別的主機（防 SSRF）
- 不跟隨上游的重新導向（避免把 key 帶到別的網址）
- 每個 agent 對每個服務有自己的政策：allow（直接轉送）、approve（要 owner 核准）、其餘一律拒絕
- 次數上限與違規偵測：違規太多次自動暫停 agent（緊急停止鈕），並通知 owner
- 稽核只記 agent、服務、方法、路徑、狀態碼、耗時，不記內容與 key
- 真 key 只從環境變數讀入（LEAKGUARD_KEY_<服務名稱大寫>），換 key 只需要在這裡換一次
"""
import fnmatch
import json
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urlsplit

from flask import abort, jsonify, request

import flags
from storage import RequestNotFound, RequestNotPending

# 可代理的外部服務：網址與驗證方式由 LeakGuard 登記，agent 無法更改
SERVICES = {
    "demo-api": {
        "base_url": "https://api.example.com",
        "auth_header": "Authorization",
        "auth_format": "Bearer {key}",
        "owner": "bob",
    },
}

# 每個 agent 對每個服務的政策；沒有列出的服務或請求一律拒絕
POLICIES = {
    "duet-bot": {
        "demo-api": {
            "allow": [("GET", "/v1/*")],
            "approve": [("POST", "/v1/payments*"), ("DELETE", "/v1/*")],
            "rate_per_minute": 30,
        },
    },
}

METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
MAX_BODY = 64 * 1024            # agent 送來的內容上限
MAX_RESPONSE = 256 * 1024       # 回傳給 agent 的內容上限
VIOLATION_LIMIT = 5             # 5 分鐘內違規達此次數 → 自動暫停
VIOLATION_WINDOW = 300


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None             # 不跟隨重新導向：3xx 直接回給 agent


_opener = urllib.request.build_opener(_NoRedirect)


def http_forward(method, url, headers, data, timeout=10):
    """實際送出請求；回傳 (狀態碼, content-type, 內容 bytes)。測試時可替換。"""
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with _opener.open(req, timeout=timeout) as resp:  # noqa: S310 - 網址來自 SERVICES 登記
            return resp.status, resp.headers.get("Content-Type", ""), resp.read(MAX_RESPONSE + 1)
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Content-Type", "") if e.headers else "", (e.read(MAX_RESPONSE + 1) if e.fp else b"")


def service_keys_from_env(environ=None):
    environ = os.environ if environ is None else environ
    return {name: environ[f"LEAKGUARD_KEY_{name.upper().replace('-', '_')}"]
            for name in SERVICES if environ.get(f"LEAKGUARD_KEY_{name.upper().replace('-', '_')}")}


def safe_url(base_url, path):
    """組出上游網址；路徑若會跳到別的主機或往上層跳，就回 None。"""
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
        return None
    if any(bad in path for bad in ("\\", "@", "..", "#", "\r", "\n", " ")) or "://" in path:
        return None
    if "%" in path.split("?", 1)[0]:
        return None             # 路徑不收編碼字元（%2e%2e 之類會繞過政策比對）
    url = base_url.rstrip("/") + path
    base, out = urlsplit(base_url), urlsplit(url)
    if (out.scheme, out.netloc) != (base.scheme, base.netloc):
        return None
    return url


def match_rule(rules, method, path):
    route = path.split("?", 1)[0]
    return any(method == m and fnmatch.fnmatchcase(route, pattern) for m, pattern in rules)


def register_proxy(app, users, log, current_agent, notify_users, current_user, check_csrf):
    def now():
        return datetime.now(timezone.utc)

    def owners_of(service):
        owner = SERVICES[service]["owner"]
        admins = [u for u, info in users.items() if info["role"] == "admin"]
        return list(dict.fromkeys([owner, *admins]))

    def violation(agent, reason, **kw):
        """記錄違規；短時間內太多次就自動暫停 agent，並通知 owner。"""
        log(f"agent:{agent}", "proxy_denied", reason=reason, **kw)
        app.store.record_event(agent, "violation", time.time())
        recent = app.store.count_events(agent, ["violation"], time.time() - VIOLATION_WINDOW)
        if recent >= VIOLATION_LIMIT and not app.store.is_suspended(agent):
            app.store.set_suspended(agent, True, "leakguard", f"auto: {recent} violations in 5 minutes",
                                    now().isoformat())
            recipients = list(dict.fromkeys(u for s in POLICIES.get(agent, {}) for u in owners_of(s)))
            notify_users(recipients, "agent_suspended",
                         f"{agent} 在 5 分鐘內違規 {recent} 次，已自動暫停；請檢查後由 admin 恢復")

    def forward(agent, service, method, path, body):
        cfg = SERVICES[service]
        key = app.config["SERVICE_KEYS"].get(service)
        if not key:
            abort(503)          # 這個服務沒有設定 key
        url = safe_url(cfg["base_url"], path)
        headers = {cfg["auth_header"]: cfg["auth_format"].format(key=key), "User-Agent": "LeakGuard-proxy"}
        data = None
        if body is not None:
            data = body.encode()
            headers["Content-Type"] = "application/json"
        started = time.monotonic()
        try:
            status, ctype, content = app.http_forward(method, url, headers, data)
        except OSError:
            log(f"agent:{agent}", "proxy_call", service=service, method=method, path=path.split("?", 1)[0],
                status=502, ms=round((time.monotonic() - started) * 1000))
            abort(502)
        log(f"agent:{agent}", "proxy_call", service=service, method=method, path=path.split("?", 1)[0],
            status=status, ms=round((time.monotonic() - started) * 1000))
        truncated = len(content) > MAX_RESPONSE
        text = content[:MAX_RESPONSE].decode("utf-8", errors="replace")
        # 保險：上游若把 key 原樣回傳，不要交給 agent
        text = text.replace(key, "[REDACTED]")
        return {"status": status, "content_type": ctype, "body": text, "truncated": truncated}

    @app.get("/api/agent/services")
    def agent_services():
        agent, _ = current_agent()
        policy = POLICIES.get(agent, {})
        return jsonify([{"service": s, "allow": [f"{m} {p}" for m, p in rule.get("allow", [])],
                         "needs_approval": [f"{m} {p}" for m, p in rule.get("approve", [])],
                         "rate_per_minute": rule.get("rate_per_minute")}
                        for s, rule in policy.items() if s in SERVICES])

    @app.post("/api/agent/proxy")
    def agent_proxy():
        agent, _ = current_agent()
        if not flags.is_on("agent_proxy", agent):
            abort(404)
        body = request.get_json(silent=True)
        if not isinstance(body, dict) or set(body) - {"service", "method", "path", "body", "reason"}:
            abort(400)
        service, method, path = body.get("service"), body.get("method"), body.get("path")
        payload, reason = body.get("body"), body.get("reason", "")
        if not isinstance(service, str) or not isinstance(method, str) or not isinstance(reason, str):
            abort(400)
        method = method.upper()
        if method not in METHODS or len(reason) > 300:
            abort(400)
        if payload is not None:
            payload = payload if isinstance(payload, str) else json.dumps(payload)
            if len(payload) > MAX_BODY:
                abort(413)
        policy = POLICIES.get(agent, {}).get(service)
        if service not in SERVICES or policy is None:
            violation(agent, "service_not_allowed", service=service)
            abort(403)
        if safe_url(SERVICES[service]["base_url"], path) is None:
            violation(agent, "bad_path", service=service)
            abort(400)
        limit = policy.get("rate_per_minute", 30)
        if app.store.count_events(agent, ["call"], time.time() - 60) >= limit:
            violation(agent, "rate_limited", service=service)
            abort(429)
        if match_rule(policy.get("allow", []), method, path):
            app.store.record_event(agent, "call", time.time())
            return jsonify(ok=True, result=forward(agent, service, method, path, payload))
        if match_rule(policy.get("approve", []), method, path):
            if not reason:
                abort(400)      # 需要核准的請求必須說明理由
            req = app.store.create_proxy_request(agent, service, method, path, payload, reason, now().isoformat())
            log(f"agent:{agent}", "proxy_approval_requested", service=service, method=method,
                path=path.split("?", 1)[0], request=req["id"])
            notify_users(owners_of(service), "proxy_approval_requested",
                         f"{agent} 想透過 {service} 執行 {method} {path.split('?', 1)[0]}：{reason}；請到 LeakGuard 核准或拒絕",
                         request_id=req["id"])
            return jsonify(ok=True, pending=True, request_id=req["id"],
                           note="needs approval by the service owner"), 202
        violation(agent, "not_in_policy", service=service, method=method, path=path.split("?", 1)[0])
        abort(403)

    @app.get("/api/agent/proxy-requests/<int:request_id>")
    def agent_proxy_request(request_id):
        agent, _ = current_agent()
        req = app.store.get_proxy_request(request_id)
        if req is None or req["agent"] != agent:
            abort(404)
        req.pop("body", None)
        return jsonify(request=req)

    # ---- owner 端：核准代理請求、暫停／恢復 agent --------------------------
    def decide(request_id, approve):
        name, info = current_user()
        check_csrf()
        return jsonify(decide_as(name, info, request_id, approve, via="web"))

    def decide_as(name, info, request_id, approve, via):
        req = app.store.get_proxy_request(request_id)
        if req is None or req["service"] not in SERVICES:
            abort(404)
        if info["role"] != "admin" and SERVICES[req["service"]]["owner"] != name:
            log(name, "proxy_decision_denied", request=request_id)
            abort(403)
        if approve and app.store.is_suspended(req["agent"]):
            abort(409)          # agent 已被暫停：不執行它之前的申請
        if approve and not app.config["SERVICE_KEYS"].get(req["service"]):
            abort(503)          # 先確認有 key，避免核准後卻無法執行
        try:
            req = app.store.claim_proxy_request(request_id, name, approve, now().isoformat())
        except RequestNotFound:
            abort(404)
        except RequestNotPending:
            abort(409)
        log(name, "proxy_request_" + req["status"], agent=req["agent"], service=req["service"],
            method=req["method"], path=req["path"].split("?", 1)[0], request=request_id, via=via)
        result = None
        if approve:
            result = forward(req["agent"], req["service"], req["method"], req["path"], req.get("body"))
            app.store.finish_proxy_request(request_id, result["status"], result["body"])
        where = "（在 Duet 中）" if via == "mcp" else ""
        notify_users(owners_of(req["service"]), "proxy_request_" + req["status"],
                     f"{name}{where}{'核准' if approve else '拒絕'}了 {req['agent']} 的 {req['method']} "
                     f"{req['path'].split('?', 1)[0]}", request_id=request_id)
        return {"ok": True, "status": req["status"], "upstream_status": result and result["status"],
                "result": result}

    @app.post("/proxy-requests/<int:request_id>/approve")
    def approve_proxy(request_id):
        return decide(request_id, True)

    @app.post("/proxy-requests/<int:request_id>/reject")
    def reject_proxy(request_id):
        return decide(request_id, False)

    @app.post("/admin/agents/<agent>/suspend")
    def suspend_agent(agent):
        # 緊急停止：admin 與 repo owner 都能按
        name, info = current_user()
        check_csrf()
        if info["role"] not in ("admin", "repo_owner"):
            abort(403)
        if agent not in POLICIES and agent not in app.config["AGENT_TOKEN_HASHES"]:
            abort(404)
        app.store.set_suspended(agent, True, name, "manual", now().isoformat())
        recipients = list(dict.fromkeys(u for s in POLICIES.get(agent, {}) for u in owners_of(s)))
        notify_users(recipients, "agent_suspended", f"{name} 暫停了 {agent}")
        return jsonify(ok=True, agent=agent, suspended=True)

    @app.post("/admin/agents/<agent>/resume")
    def resume_agent(agent):
        # 恢復只限 admin
        name, info = current_user()
        check_csrf()
        if info["role"] != "admin":
            abort(403)
        if agent not in POLICIES and agent not in app.config["AGENT_TOKEN_HASHES"]:
            abort(404)
        app.store.set_suspended(agent, False, name, "manual", now().isoformat())
        return jsonify(ok=True, agent=agent, suspended=False)

    def pending_for(name, info):
        return [r for r in app.store.list_proxy_requests("pending")
                if r["service"] in SERVICES and (info["role"] == "admin" or SERVICES[r["service"]]["owner"] == name)]

    return pending_for, decide_as
