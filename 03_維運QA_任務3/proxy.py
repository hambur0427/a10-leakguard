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
import http.client
import ipaddress
import json
import os
import re
import socket
import time
from datetime import datetime, timezone
from urllib.parse import quote, quote_plus, urlencode, urlsplit

from flask import abort, jsonify, request

import env_keys
import flags
from service_registry import is_public_ip
from storage import RequestNotFound, RequestNotPending

# 可代理的外部服務：網址與驗證方式由 LeakGuard 登記，agent 無法更改
SERVICES = {
    "demo-api": {
        "base_url": "https://api.example.com",
        "auth_header": "Authorization",
        "auth_format": "Bearer {key}",
        "owner": "bob",
    },
    # 真實外部服務（本機測試用）；key_env 指定 key 從哪個環境變數讀
    "github": {
        "base_url": "https://api.github.com",
        "auth_header": "Authorization",
        "auth_format": "Bearer {key}",
        "owner": "bob",
        "key_env": "GITHUB_TOKEN",
    },
    "httpbin": {
        "base_url": "https://httpbin.org",
        "auth_header": "Authorization",
        "auth_format": "Bearer {key}",
        "owner": "bob",
        "key_env": "HTTPBIN_TOKEN",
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
        "github": {
            "allow": [("GET", "/*")],          # 只放行 GET；其他方法一律拒絕
            "rate_per_minute": 30,
        },
        "httpbin": {
            "allow": [("GET", "/headers"), ("GET", "/get")],
            "rate_per_minute": 30,
        },
    },
}

METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
MAX_BODY = 64 * 1024            # agent 送來的內容上限
MAX_RESPONSE = 256 * 1024       # 回傳給 agent 的內容上限
VIOLATION_LIMIT = 5             # 5 分鐘內違規達此次數 → 自動暫停
VIOLATION_WINDOW = 300


class BlockedAddress(OSError):
    """主機解析到本機、內網或其他非公開位址：拒絕連線（防 SSRF）。"""


def resolve_public_ip(host, port):
    """解析主機，所有位址都必須是公開位址，回傳要連線的那一個。

    連線時直接連這個 IP（不再查一次 DNS），避免檢查後 DNS 改指到內網（DNS rebinding）。
    """
    try:
        ip = ipaddress.ip_address(host)
        addresses = [ip]
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as e:
            raise OSError(f"cannot resolve {host}") from e
        addresses = [ipaddress.ip_address(info[4][0].split("%")[0]) for info in infos]
    if not addresses or not all(is_public_ip(a) for a in addresses):
        raise BlockedAddress(f"{host} resolves to a non-public address")
    return str(addresses[0])


_TLS_CONTEXT = None             # None：系統預設（驗證憑證與主機名稱）；測試可換成信任自簽憑證的 context


class _PinnedHTTPS(http.client.HTTPSConnection):
    """連到事先檢查過的 IP，但 TLS 憑證與 SNI 仍以原本的主機名稱驗證。"""

    def __init__(self, host, port, ip, timeout):
        super().__init__(host, port, timeout=timeout, context=_TLS_CONTEXT)
        self._ip = ip

    def connect(self):
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class _PinnedHTTP(http.client.HTTPConnection):
    """只給本機測試的假伺服器用；代理與測試連線的網址一律先經過 safe_url，只會是 https。"""

    def __init__(self, host, port, ip, timeout):
        super().__init__(host, port, timeout=timeout)
        self._ip = ip

    def connect(self):
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)


def http_forward(method, url, headers, data, timeout=10, resolve=None):
    """實際送出請求；回傳 (狀態碼, content-type, 內容 bytes)。測試時可替換。

    - 先解析主機、確認是公開位址，再連到那個 IP（resolve 可替換，只給測試用）
    - 用 http.client 直接送：不跟隨任何重新導向，3xx 原樣回傳（key 不會被帶去 Location 的網址）
    - 不使用環境變數裡的 HTTP(S)_PROXY
    """
    parts = urlsplit(url)
    if parts.scheme not in ("https", "http") or not parts.hostname or parts.username or parts.password:
        raise ValueError("unsupported upstream url")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    ip = (resolve or resolve_public_ip)(parts.hostname, port)
    conn_cls = _PinnedHTTPS if parts.scheme == "https" else _PinnedHTTP
    conn = conn_cls(parts.hostname, port, ip, timeout)
    target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    try:
        conn.request(method, target, body=data, headers=headers)
        resp = conn.getresponse()
        return resp.status, resp.getheader("Content-Type", ""), resp.read(MAX_RESPONSE + 1)
    finally:
        conn.close()


def apply_auth(cfg, key, url):
    """依服務的認證設定放上 key：回傳 (網址, 要加的標頭)。"""
    auth = cfg.get("auth") or {"type": "header", "header": cfg["auth_header"], "format": cfg["auth_format"]}
    if auth["type"] == "query":
        return url + ("&" if "?" in url else "?") + urlencode({auth["param"]: key}), {}
    return url, {auth["header"]: auth["format"].format(key=key)}


def key_env_name(name):
    return SERVICES[name].get("key_env") or f"LEAKGUARD_KEY_{name.upper().replace('-', '_')}"


def service_keys_from_env(environ=None):
    environ = os.environ if environ is None else environ
    return {name: environ[key_env_name(name)] for name in SERVICES if environ.get(key_env_name(name))}


# 路徑只收這些 ASCII 字元；查詢字串另外允許 %XX 編碼。控制字元、空白、非 ASCII（例如全形字、∕）一律不收
_PATH_RE = re.compile(r"/[A-Za-z0-9\-._~!$&'()*+,;=:/]*")
_QUERY_RE = re.compile(r"(?:[A-Za-z0-9\-._~!$&'()*+,;=:/?]|%[0-9A-Fa-f]{2})*")


def safe_url(base_url, path):
    """組出上游網址；只要可能跳到別的主機、往上層跳或不是 https，就回 None。

    先擋可疑的寫法，拼完再確認：scheme 是 https、主機與連接埠完全等於登記的主機、沒有帳密。
    """
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//") or len(path) > 2048:
        return None
    route, _, query = path.partition("?")
    if not _PATH_RE.fullmatch(route) or not _QUERY_RE.fullmatch(query):
        return None
    if "@" in path or "://" in path or ".." in route or "//" in route:
        return None
    if re.search(r"%(0[0-9A-Fa-f]|1[0-9A-Fa-f]|7[Ff])", query):
        return None             # 查詢字串不收編碼過的控制字元（例如 %0d%0a）
    base = urlsplit(base_url)
    url = base_url.rstrip("/") + path
    out = urlsplit(url)
    if base.scheme != "https" or out.scheme != "https" or not out.hostname:
        return None
    if out.username or out.password or out.hostname != base.hostname or out.port != base.port:
        return None
    return url


def match_rule(rules, method, path):
    route = path.split("?", 1)[0]
    return any(method == m and fnmatch.fnmatchcase(route, pattern) for m, pattern in rules)


def register_proxy(app, users, log, current_agent, notify_users, current_user, check_csrf):
    def now():
        return datetime.now(timezone.utc)

    # ---- 服務來源：proxy.py 內建（SERVICES）＋ 擁有者在網頁新增的（app.registry） ----
    def service_cfg(service):
        if service in SERVICES:
            return SERVICES[service]
        return app.registry.active(service)

    def service_key(service):
        if service in SERVICES:
            return app.config["SERVICE_KEYS"].get(service)
        svc = app.registry.active(service)
        if not svc:
            return None
        # 網頁新增的服務：key 存在 services.json；agent 提出的服務：key 只記 .env 裡的名稱，用到時才讀
        return svc.get("key") or env_keys.lookup(svc.get("key_env"))

    def policy_for(agent, service):
        if service in SERVICES:
            return POLICIES.get(agent, {}).get(service)
        svc = app.registry.active(service)
        if svc and agent in svc["agents"]:
            return {"allow": [tuple(r) for r in svc["rules"]["allow"]],
                    "approve": [tuple(r) for r in svc["rules"]["approve"]],
                    "rate_per_minute": svc["rate_per_minute"]}
        return None

    def policies_of(agent):
        out = {s: rule for s, rule in POLICIES.get(agent, {}).items() if s in SERVICES}
        for name in app.registry.all():
            if name not in SERVICES:
                rule = policy_for(agent, name)
                if rule is not None:
                    out[name] = rule
        return out

    def not_ready(agent, service):
        """服務已開放給這個 agent、但還不能用時，回給 agent 的說明（不算違規）；其他情況回 None。"""
        svc = app.registry.all().get(service) if service not in SERVICES else None
        if not svc or agent not in svc.get("agents", []) or not svc.get("enabled", True):
            return None
        state, change = svc.get("state", "active"), svc.get("pending_change")
        if state == "needs_setup" and not change:
            return (f"service '{service}' needs setup: the owner added its API key but not its address. "
                    f"Call propose_service with name='{service}', the official https base_url and a test_path that "
                    f"needs the key; omit key_name and access (the owner set access to '{svc.get('access')}' and "
                    f"only the owner can change it). The owner must approve the host, then LeakGuard tests the "
                    f"connection and enables it.")
        if change or state == "pending":
            return f"service '{service}' is waiting for the owner to approve its settings; try again later"
        if state == "failed":
            return f"service '{service}' failed its connection test: {svc.get('message')}"
        return None

    def owners_of(service):
        owner = service_cfg(service)["owner"]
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
            recipients = list(dict.fromkeys(u for s in policies_of(agent) for u in owners_of(s)))
            notify_users(recipients, "agent_suspended",
                         f"{agent} 在 5 分鐘內違規 {recent} 次，已自動暫停；請檢查後由 admin 恢復")

    def forward(agent, service, method, path, body):
        cfg = service_cfg(service)
        key = service_key(service)
        if cfg is None or not key:
            abort(503)          # 這個服務沒有設定 key（或剛被停用、刪除）
        url, auth_headers = apply_auth(cfg, key, safe_url(cfg["base_url"], path))
        headers = {**auth_headers, "User-Agent": "LeakGuard-proxy"}
        data = None
        if body is not None:
            data = body.encode()
            headers["Content-Type"] = "application/json"
        started = time.monotonic()
        try:
            status, ctype, content = app.http_forward(method, url, headers, data)
        except BlockedAddress:
            log(f"agent:{agent}", "proxy_denied", reason="non_public_address", service=service,
                host=urlsplit(url).hostname)
            abort(502)          # 主機解析到本機或內網：不連線
        except (OSError, ValueError):
            log(f"agent:{agent}", "proxy_call", service=service, method=method, path=path.split("?", 1)[0],
                status=502, ms=round((time.monotonic() - started) * 1000))
            abort(502)
        log(f"agent:{agent}", "proxy_call", service=service, method=method, path=path.split("?", 1)[0],
            status=status, ms=round((time.monotonic() - started) * 1000))
        truncated = len(content) > MAX_RESPONSE
        text = content[:MAX_RESPONSE].decode("utf-8", errors="replace")
        # 保險：上游若把 key 原樣回傳，不要交給 agent
        for form in {key, quote(key, safe=""), quote_plus(key)}:
            text = text.replace(form, "[REDACTED]")
        return {"status": status, "content_type": ctype, "body": text, "truncated": truncated}

    @app.get("/api/agent/services")
    def agent_services():
        agent, _ = current_agent()
        ready = [{"service": s, "allow": [f"{m} {p}" for m, p in rule.get("allow", [])],
                  "needs_approval": [f"{m} {p}" for m, p in rule.get("approve", [])],
                  "rate_per_minute": rule.get("rate_per_minute")}
                 for s, rule in policies_of(agent).items()]
        # 已開放給這個 agent、但還要補設定或等核准的服務，也列出來並說明下一步
        waiting = [{"service": name, "ready": False, "needs_setup": svc.get("state") == "needs_setup"
                    and not svc.get("pending_change"), "max_access": svc.get("max_access"),
                    "access": svc.get("access"), "access_set_by": "owner",
                    "note": not_ready(agent, name)}
                   for name, svc in sorted(app.registry.all().items())
                   if name not in SERVICES and not_ready(agent, name)]
        return jsonify(ready + waiting)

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
        policy = policy_for(agent, service)
        if policy is None:
            note = not_ready(agent, service)
            if note:
                return jsonify(error=note, next_step="propose_service" if "needs setup" in note else "wait"), 409
            violation(agent, "service_not_allowed", service=service)
            abort(403)
        if safe_url(service_cfg(service)["base_url"], path) is None:
            violation(agent, "bad_path", service=service)
            abort(400)
        limit = policy.get("rate_per_minute", 30)
        if app.store.count_events(agent, [f"call:{service}"], time.time() - 60) >= limit:
            violation(agent, "rate_limited", service=service)
            abort(429)
        if match_rule(policy.get("allow", []), method, path):
            app.store.record_event(agent, f"call:{service}", time.time())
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
        cfg = service_cfg(req["service"]) if req else None
        if req is None or cfg is None:
            abort(404)
        if info["role"] != "admin" and cfg["owner"] != name:
            log(name, "proxy_decision_denied", request=request_id)
            abort(403)
        if approve and app.store.is_suspended(req["agent"]):
            abort(409)          # agent 已被暫停：不執行它之前的申請
        if approve and not service_key(req["service"]):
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
        recipients = list(dict.fromkeys(u for s in policies_of(agent) for u in owners_of(s)))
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
        out = []
        for r in app.store.list_proxy_requests("pending"):
            cfg = service_cfg(r["service"])
            if cfg and (info["role"] == "admin" or cfg["owner"] == name):
                out.append(r)
        return out

    return pending_for, decide_as
