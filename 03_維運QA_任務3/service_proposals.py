"""讓 agent 提出要註冊的服務；擁有者核准後自動測試連線，成功才啟用。

使用者只要在 .env 寫 LEAKGUARD_KEY_<名稱>=...，其餘交給 agent：
- agent 用 key 的「名稱」提出服務設定（網址、key 放法、權限、測試路徑），永遠拿不到 key 的值
- 提出的服務先是「待核准」：擁有者在 LeakGuard 的服務頁或 Duet 的確認視窗同意才繼續
- 確認內容清楚寫出 key 會送到哪個主機、開放哪些方法；權限超過「只能讀取」或主機變更時特別標示
- 核准後用這把 key 跑一次測試連線（含自動偵測標頭），成功才啟用；失敗就不啟用
- 已啟用的服務要改設定（包括主機），agent 只能再提出一次，要重新核准
"""
import re
import threading
from datetime import datetime, timezone

from flask import abort, jsonify, redirect, request, session

import env_keys
import flags
from proxy import SERVICES
from service_probe import probe
from service_registry import (access_locked, locked_access, ACCESS_LABELS, ServiceError, check_base_url, check_rate, make_auth,
                              normalize_prefix, rules_for)

OWNER_ROLES = ("repo_owner", "admin")
AGENT_ACCESS = ("read", "approve_writes", "all")
FIELDS = {"name", "base_url", "key_name", "auth", "header_name", "header_format", "param_name", "access",
          "path_prefix", "rate_per_minute", "test_path", "reason"}


def _clean(text, limit=200):
    return re.sub(r"\s+", " ", str(text or "")).strip()[:limit]


def methods_text(rules):
    allow = "、".join(f"{m} {p}" for m, p in rules["allow"]) or "（無）"
    approve = "、".join(f"{m} {p}" for m, p in rules["approve"])
    return allow, approve


def prompt_for(name, cfg, proposal, is_change):
    """給擁有者看的確認內容（網頁與 Duet 共用）。agent 提供的文字只放在最後、並標明僅供參考。"""
    host = cfg["host"] if "host" in cfg else check_base_url(cfg["base_url"]).split("/")[2]
    allow, approve = methods_text(cfg["rules"])
    action = "補齊設定" if cfg.get("setup") else ("修改" if is_change else "新增")
    lines = [f"LeakGuard：{proposal['agent']} 提出{action}服務「{name}」。",
             f"⚠ 會把{cfg['key_desc']}送到這個主機：{host}",
             f"（完整網址 {cfg['base_url']}）"]
    if is_change and proposal.get("previous_host") and proposal["previous_host"] != host:
        lines.append(f"⚠ 主機變更：{proposal['previous_host']} → {host}")
    lines.append(f"開放的方法：直接放行 {allow}" + (f"；要你核准 {approve}" if approve else ""))
    if cfg.get("access_locked"):
        lines.append(f"權限：沿用你設定的「{ACCESS_LABELS[cfg['access']]}」（agent 不能更改，要改請到服務頁）")
    elif cfg["access"] != "read":
        lines.append(f"⚠ 權限比預設「只能讀取」多：agent 要求「{ACCESS_LABELS[cfg['access']]}」（核准時可以改）")
    lines.append(f"key 放法：{cfg['auth_label'] if 'auth_label' in cfg else cfg['auth']['type']}；"
                 f"測試路徑：{cfg['test_path']}")
    if proposal.get("reason"):
        lines.append(f"agent 的理由（僅供參考）：「{proposal['reason']}」")
    lines.append("同意後會先用這把 key 測試連線，成功才啟用。要同意嗎？")
    return "\n".join(lines)


def key_desc(src, svc):
    """確認內容裡描述是哪一把 key（不含值）。"""
    if src.get("key_env"):
        return f" .env 裡的 key「{src['key_env']}」"
    return f"擁有者在服務頁存的 key（末 4 碼 {svc.get('key_last4')}）"


def register_service_proposals(app, users, log, current_agent, notify_users, current_user, check_csrf):
    decide_lock = threading.Lock()

    def owners():
        return [u for u, info in users.items() if info["role"] in OWNER_ROLES]

    def now():
        return datetime.now(timezone.utc).isoformat()

    def target_name(body):
        return (body.get("name") or "").strip().lower()

    def effective(svc, src, is_change):
        """實際會套用的權限與規則：變更既有服務一律用擁有者目前的設定（擁有者之後在網頁改了也以最新的為準）。"""
        if is_change and access_locked(svc):
            return locked_access(svc, src.get("prefix", ""))
        return src["access"], src["rules"]

    def build_cfg(body, target):
        """檢查 agent 提出的設定；錯誤訊息會原樣給 agent。target 是同名的既有服務（可能是 None）。"""
        owner_key = target is not None and "key" in target          # 擁有者在服務頁存了 key
        key_env = body.get("key_name") or None
        if owner_key:
            if key_env:
                raise ServiceError("這個服務的 key 由擁有者在服務頁設定，不用提供 key_name")
        elif not isinstance(key_env, str) or not env_keys.usable(key_env):
            raise ServiceError("key_name 要是 .env 裡的 LEAKGUARD_KEY_<名稱>（用 list_key_names 查可用的名稱）")
        elif env_keys.lookup(key_env) is None:
            raise ServiceError(f".env 裡找不到 {key_env}；請使用者先在 .env 加上 {key_env}=<key>")
        auth_type = body.get("auth") or "auto"
        if auth_type == "auto":
            auth = {"type": "auto"}
        elif auth_type in ("bearer", "header", "query"):
            auth = make_auth(auth_type, body.get("header_name") or "", body.get("header_format") or "",
                             body.get("param_name") or "")
        else:
            raise ServiceError("auth 只能是 auto、bearer、header、query")
        prefix = normalize_prefix(body.get("path_prefix") or "")
        requested = body.get("access") or None
        if requested is not None and requested not in AGENT_ACCESS:
            raise ServiceError("access 只能是 read、approve_writes、all")
        if access_locked(target):
            # 既有服務：權限由擁有者在網頁設定，agent 不能改（不帶 access 或帶一樣的值才接受）
            access, rules = locked_access(target, prefix)
            if requested is not None and requested != access:
                raise ServiceError(
                    f"access 不能更改：服務「{target_name(body)}」的權限由擁有者在 LeakGuard 服務頁設定"
                    f"（目前是 {access}：{ACCESS_LABELS.get(access, access)}）。請不要帶 access 參數，"
                    f"LeakGuard 會沿用擁有者的設定")
        else:
            # 全新的服務：預設「只能讀取」，擁有者核准時決定
            access = requested or "read"
            rules = rules_for(access, prefix)
        test_path = (body.get("test_path") or "").strip()
        if not test_path:
            raise ServiceError("請提供 test_path：一條要 key 才會成功的 GET 路徑，核准後用它測試連線")
        base_url = check_base_url(body.get("base_url"))
        return {"base_url": base_url, "auth": auth, "access": access, "prefix": prefix,
                "rules": rules, "rate_per_minute": check_rate(30 if body.get("rate_per_minute") is None else body["rate_per_minute"]),
                "test_path": test_path, "key_env": key_env}

    def owner_item(name, svc, is_change):
        """待核准項目（Owner API 與網頁共用）。"""
        src = svc["pending_change"] if is_change else svc
        access, rules = effective(svc, src, is_change)
        cfg = app.registry._public_cfg({**src, "access": access, "rules": rules})
        cfg["access_locked"] = bool(is_change and access_locked(svc))
        cfg["key_env"] = src.get("key_env")
        cfg["key_desc"] = key_desc(src, svc)
        cfg["setup"] = is_change and not svc.get("base_url")
        proposal = src["proposal"]
        allow, approve = methods_text(cfg["rules"])
        return {"kind": "service", "id": proposal["id"], "agent": proposal["agent"], "reason": proposal["reason"],
                "name": name, "is_change": is_change, "state": svc.get("state"), "message": svc.get("message"),
                "base_url": cfg["base_url"], "host": cfg["host"], "key_env": cfg["key_env"],
                "key_desc": cfg["key_desc"], "setup": cfg["setup"],
                "key_last4": svc.get("key_last4"),
                "key_found": "key" in svc if not cfg["key_env"] else env_keys.lookup(cfg["key_env"]) is not None,
                "allow": allow, "needs_approval": approve, "access": cfg["access"],
                "access_label": cfg["access_label"], "access_locked": cfg["access_locked"],
                "requested_access": src["access"],
                "more_than_read": cfg["access"] != "read" and not cfg["access_locked"],
                "previous_host": proposal.get("previous_host"),
                "host_changed": bool(is_change and proposal.get("previous_host")
                                     and proposal["previous_host"] != cfg["host"]),
                "auth_label": cfg["auth_label"], "test_path": cfg["test_path"],
                "prompt": prompt_for(name, cfg, proposal, is_change)}

    def pending_for(name, info, include_failed=False):
        if info["role"] not in OWNER_ROLES:
            return []
        items = []
        for svc_name, svc in sorted(app.registry.all().items()):
            if svc.get("owner") and info["role"] != "admin" and svc["owner"] != name:
                continue
            if svc.get("pending_change"):
                items.append(owner_item(svc_name, svc, True))
            elif svc.get("state") == "pending" or (include_failed and svc.get("state") == "failed"):
                items.append(owner_item(svc_name, svc, False))
        return items

    # ---------- agent 端 ----------
    @app.get("/api/agent/key-names")
    def agent_key_names():
        current_agent()
        used = {}
        for svc_name, svc in app.registry.all().items():
            for ref in (svc.get("key_env"), (svc.get("pending_change") or {}).get("key_env")):
                if ref:
                    used.setdefault(ref, []).append(svc_name)
        return jsonify([{"key_name": n, "used_by": sorted(set(used.get(n, [])))} for n in env_keys.names()])

    @app.post("/api/agent/service-proposals")
    def agent_propose():
        agent, _ = current_agent()
        if not flags.is_on("agent_proxy", agent):
            abort(404)
        body = request.get_json(silent=True)
        if not isinstance(body, dict) or set(body) - FIELDS:
            return jsonify(error=f"unknown fields; allowed: {', '.join(sorted(FIELDS))}"), 400
        try:
            target = app.registry.all().get((body.get("name") or "").strip().lower())
            cfg = build_cfg(body, target)
            reason = _clean(body.get("reason"), 300)
            svc = app.registry.propose(body.get("name"), cfg, agent, reason, reserved=set(SERVICES))
        except ServiceError as e:
            return jsonify(error=e.message), 400
        name = svc["name"]
        raw = app.registry.all()[name]
        is_change = bool(raw.get("pending_change"))
        item = owner_item(name, raw, is_change)
        log(f"agent:{agent}", "service_proposed", service=name, host=item["host"], key=item["key_desc"],
            access=item["access"], proposal=item["id"], change=is_change)
        notify_users(owners(), "service_proposed",
                     f"{agent} 提出{'修改' if is_change else '新增'}服務 {name}（key 會送到 {item['host']}）；"
                     f"請到 LeakGuard 的服務頁或 Duet 核准", request_id=item["id"])
        return jsonify(ok=True, pending=True, proposal_id=item["id"], name=name, host=item["host"],
                       allow=item["allow"], needs_approval=item["needs_approval"], prompt=item["prompt"],
                       note="waiting for the owner to approve; then LeakGuard tests the connection"), 202

    @app.get("/api/agent/service-proposals/<int:proposal_id>")
    def agent_proposal_status(proposal_id):
        agent, _ = current_agent()
        for svc_name, svc in app.registry.all().items():
            change = svc.get("pending_change")
            if change and change["proposal"]["id"] == proposal_id and change["proposal"]["agent"] == agent:
                return jsonify(proposal_id=proposal_id, name=svc_name, state="pending", change=True)
            last = svc.get("last_change") or {}
            if last.get("id") == proposal_id and last.get("agent") == agent:
                return jsonify(proposal_id=proposal_id, name=svc_name, state=last["state"], message=last["message"],
                               change=True)
            p = svc.get("proposal") or {}
            if p.get("id") == proposal_id and p.get("agent") == agent:
                return jsonify(proposal_id=proposal_id, name=svc_name, state=svc.get("state", "active"),
                               message=svc.get("message"), host=app.registry._public_cfg(svc)["host"])
        abort(404)

    # ---------- 擁有者：核准、拒絕、重新測試 ----------
    def decide(name, info, proposal_id, approve, via, read_only=False, access=None):
        """access：擁有者核准全新服務時選的權限（網頁）；變更既有服務時一律用擁有者目前的設定。"""
        if info["role"] not in OWNER_ROLES:
            log(name, "service_decision_denied", proposal=proposal_id)
            abort(403)
        with decide_lock:                                  # 一次只處理一個決定，避免重複核准
            found = app.registry.find_proposal(proposal_id)
            if found is None:
                abort(404)
            svc_name, svc, is_change = found
            if svc.get("owner") and info["role"] != "admin" and svc["owner"] != name:
                log(name, "service_decision_denied", proposal=proposal_id, service=svc_name)
                abort(403)                                 # 擁有者自己新增的服務，只有他或 admin 能核准
            src = svc["pending_change"] if is_change else svc
            where = "（在 Duet 中）" if via == "mcp" else ""
            if not approve:
                def reject(s):
                    if is_change:
                        p = s.pop("pending_change")["proposal"]
                        s["last_change"] = {"id": p["id"], "agent": p["agent"], "state": "rejected",
                                            "message": f"{name} 拒絕了這次變更"}
                    else:
                        s["state"], s["message"] = "rejected", f"{name} 拒絕了"
                app.registry.update(svc_name, reject)
                log(name, "service_proposal_rejected", service=svc_name, proposal=proposal_id, via=via)
                notify_users(owners(), "service_rejected", f"{name}{where}拒絕了服務 {svc_name} 的提議")
                return {"ok": True, "status": "rejected", "service": svc_name}

            cfg = dict(src)
            cfg["access"], cfg["rules"] = effective(svc, src, is_change)
            chosen = "read" if read_only else access
            if chosen and not (is_change and access_locked(svc)):
                if chosen not in AGENT_ACCESS:
                    abort(400)
                cfg["access"], cfg["rules"] = chosen, rules_for(chosen, cfg.get("prefix", ""))
            key = env_keys.lookup(cfg["key_env"]) if cfg.get("key_env") else svc.get("key")
            if key is None:
                result = {"ok": False, "message": f".env 裡找不到 {cfg.get('key_env')}，請先加上再重新測試",
                          "attempts": []}
            else:
                auth = None if cfg["auth"]["type"] == "auto" else cfg["auth"]
                try:
                    result = probe(app.http_forward, app.probe_gate, cfg["base_url"], cfg["test_path"], key,
                                   cfg["rate_per_minute"], auth=auth, host_check=app.probe_host_check)
                except ServiceError as e:
                    result = {"ok": False, "message": e.message, "attempts": []}
            stamp = now()

            def apply(s):
                if result["ok"]:
                    for k in ("base_url", "access", "prefix", "rules", "rate_per_minute", "test_path"):
                        s[k] = cfg[k]
                    if cfg.get("key_env"):
                        s["key_env"] = cfg["key_env"]
                    s["auth"] = result["auth"]                 # 偵測到的方式存下來，之後固定用
                    s["proposal"] = src["proposal"]
                    s.pop("pending_change", None)
                    s.update(state="active", enabled=s.get("enabled", True) if "key" in s else True,
                             owner=s.get("owner") or name, key_last4=key[-4:], message=result["message"],
                             verified={"at": stamp, "path": cfg["test_path"],
                                       "status": result["attempts"][-1]["status"]}, approved_by=name,
                             approved_at=stamp)
                elif is_change:                                # 變更測試失敗：維持原本設定
                    p = s.pop("pending_change")["proposal"]
                    s["last_change"] = {"id": p["id"], "agent": p["agent"], "state": "failed",
                                        "message": result["message"]}
                else:
                    s.update(state="failed", enabled=False, owner=name, message=result["message"])
            app.registry.update(svc_name, apply)

            attempts = [f"{a['label']} → {a['status']}" for a in result["attempts"]]
            status = "active" if result["ok"] else "failed"
            log(name, "service_proposal_approved" if result["ok"] else "service_proposal_test_failed",
                service=svc_name, proposal=proposal_id, via=via, host=check_base_url(cfg["base_url"]).split("/")[2],
                access=cfg["access"], requested_access=src["access"], method=result.get("auth_label"),
                attempts=attempts)
            notify_users(owners(), "service_" + status,
                         f"{name}{where}核准了服務 {svc_name}：" + ("測試成功，已啟用" if result["ok"]
                                                               else f"測試失敗，未啟用（{result['message']}）"))
            return {"ok": result["ok"], "status": status, "service": svc_name, "message": result["message"],
                    "attempts": result["attempts"], "access": cfg["access"]}

    def web_decide(proposal_id, approve, read_only=False):
        name, info = current_user()
        check_csrf()
        out = decide(name, info, proposal_id, approve, via="web", read_only=read_only,
                     access=request.form.get("access") or None)
        session["svc_notice"] = {"ok": out["ok"], "text": out.get("message") or
                                 ("已拒絕 " + out["service"] if out["status"] == "rejected" else "已完成")}
        return redirect("/services", code=303)

    @app.post("/services/proposals/<int:proposal_id>/approve")
    def proposal_approve(proposal_id):
        return web_decide(proposal_id, True, read_only=request.form.get("read_only") == "1")

    @app.post("/services/proposals/<int:proposal_id>/reject")
    def proposal_reject(proposal_id):
        return web_decide(proposal_id, False)

    return pending_for, decide
