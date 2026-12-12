"""「服務」頁：擁有者在網頁上新增、測試、停用、刪除外部服務，不用改 proxy.py、不用重啟。"""
import hashlib
import hmac
import threading
import time
from datetime import datetime, timezone

from flask import abort, jsonify, redirect, render_template, request, session

from agents import AGENTS
from proxy import POLICIES, SERVICES
from service_probe import RateGate, probe, resolve_public
from service_registry import (ACCESS_LABELS, AUTH_LABELS, TEMPLATES, ServiceError, ServiceRegistry, check_base_url,
                              check_key, make_auth, rules_for)

OWNER_ROLES = ("repo_owner", "admin")
PROBE_TTL = 30 * 60          # 測試結果保留 30 分鐘，等擁有者按儲存
FIELDS = ("template", "name", "base_url", "auth_type", "auth_header", "auth_param", "auth_format", "access",
          "prefix", "rules_allow", "rules_approve", "rate_per_minute", "test_path")


def read_form(f):
    """讀表單；範本有的欄位若空白，就用範本的值補上（不依賴瀏覽器的 JavaScript）。"""
    form = {k: (f.get(k) or "").strip() if k not in ("rules_allow", "rules_approve") else f.get(k) or ""
            for k in FIELDS}
    form["agents"] = f.getlist("agents")
    t = TEMPLATES.get(form["template"])
    if t:
        for field in ("base_url", "auth_header", "rate_per_minute", "prefix", "access", "test_path"):
            if not form[field]:
                form[field] = str(t[field])
        if not form["auth_type"]:
            form["auth_type"] = t["auth_type"]
        if not form["name"]:
            form["name"] = t["name"]
    form["access"] = form["access"] or "read"
    form["rate_per_minute"] = form["rate_per_minute"] or "30"
    return form


def chosen_auth(form):
    """使用者選的認證方式；空白代表「自動偵測」，回 None。"""
    if not form["auth_type"]:
        return None
    return make_auth(form["auth_type"], form["auth_header"] or "x-api-key", form["auth_format"],
                     form["auth_param"])


def register_services_page(app, current_user, check_csrf, log):
    app.probe_gate = RateGate()
    app.probe_results = {}                   # 指紋 → 測試成功的結果（不含 key）
    app.probe_host_check = resolve_public    # 測試時可替換
    probe_lock = threading.Lock()

    def fingerprint(base_url, key):
        msg = f"{base_url}\n{key}".encode()
        return hmac.new(app.secret_key.encode() if isinstance(app.secret_key, str) else app.secret_key,
                        msg, hashlib.sha256).hexdigest()

    def remember_probe(fp, record):
        with probe_lock:
            now = time.time()
            for k in [k for k, v in app.probe_results.items() if now - v["saved"] > PROBE_TTL]:
                del app.probe_results[k]
            app.probe_results[fp] = {**record, "saved": now}

    def recall_probe(fp):
        with probe_lock:
            rec = app.probe_results.get(fp)
            return rec if rec and time.time() - rec["saved"] <= PROBE_TTL else None

    def require_owner():
        name, info = current_user()
        if info["role"] not in OWNER_ROLES:
            log(name, "services_denied")
            abort(403)
        return name, info

    def builtin_rows():
        rows = []
        for svc_name, cfg in SERVICES.items():
            agents = sorted(a for a, pol in POLICIES.items() if svc_name in pol)
            rules = sorted({f"{m} {p}" for a in agents for m, p in POLICIES[a][svc_name].get("allow", [])})
            rows.append({"name": svc_name, "base_url": cfg["base_url"], "agents": agents, "rules": rules,
                         "has_key": bool(app.config["SERVICE_KEYS"].get(svc_name))})
        return rows

    def render(name, info, error=None, form=None, status=200):
        registered = [ServiceRegistry.public(n, s) for n, s in sorted(app.registry.all().items())]
        return render_template(
            "services.html", nav="services", user=name, role=info["role"], csrf=session["csrf"],
            builtin=builtin_rows(), registered=registered, templates=TEMPLATES, agents=sorted(AGENTS),
            access_labels=ACCESS_LABELS, auth_labels=AUTH_LABELS,
            proposals=app.pending_services(name, info, include_failed=True), proposal_notice=session.pop("svc_notice", None),
            error=error, form=form or {}, notice=request.args.get("done")), status

    def can_manage(name, info, svc):
        # agent 提出、還沒有擁有者的服務：任何擁有者都能處理
        return info["role"] == "admin" or svc.get("owner") in (name, None)

    @app.get("/services")
    def services_page():
        name, info = require_owner()
        return render(name, info)

    @app.post("/services/test")
    def services_test():
        """測試連線；認證方式選「自動偵測」時順便偵測標頭。回 JSON，不含 key。"""
        name, _ = require_owner()
        check_csrf()
        form = read_form(request.form)
        key = request.form.get("key", "")
        try:
            result = probe(app.http_forward, app.probe_gate, form["base_url"], form["test_path"], key,
                           form["rate_per_minute"], auth=chosen_auth(form), host_check=app.probe_host_check)
        except ServiceError as e:
            return jsonify(ok=False, message=e.message, attempts=[]), 400
        log(name, "service_tested", base_url=form["base_url"], path=form["test_path"].split("?", 1)[0],
            ok=result["ok"], method=result["auth_label"], key_last4=key.strip()[-4:],
            attempts=[f"{a['label']} → {a['status']}" for a in result["attempts"]])
        if result["ok"]:
            remember_probe(fingerprint(check_base_url(form["base_url"]), check_key(key)),
                           {"auth": result["auth"], "path": form["test_path"],
                            "status": result["attempts"][-1]["status"],
                            "at": datetime.now(timezone.utc).isoformat()})
        return jsonify(result)

    @app.post("/services")
    def services_add():
        name, info = require_owner()
        check_csrf()
        form = read_form(request.form)
        key = request.form.get("key", "")
        agents = [a for a in form["agents"] if a in AGENTS]
        if not form["template"] and not request.form.get("base_url", "").strip() and form["access"] != "custom":
            # 只填了名稱、key、權限：先存成「待補設定」，由 agent 用 propose_service 補齊
            try:
                svc = app.registry.add_minimal(form["name"], key, agents, form["access"], owner=name,
                                               reserved=set(SERVICES))
            except ServiceError as e:
                return render(name, info, error=e.message, form=form, status=400)
            log(name, "service_added", service=svc["name"], key_last4=svc["key_last4"], agents=svc["agents"],
                max_access=svc["max_access"], state="needs_setup")
            return redirect(f"/services?done=added:{svc['name']}", code=303)
        try:
            fp = fingerprint(check_base_url(form["base_url"]), check_key(key))
            tested = recall_probe(fp)
            auth = chosen_auth(form)
            if auth is None:
                if not tested:
                    raise ServiceError("認證方式選了「自動偵測」：請先按「測試連線」偵測成功後再儲存，或手動選擇認證方式")
                auth = tested["auth"]                      # 偵測結果存下來，之後固定用
            verified = ({"at": tested["at"], "path": tested["path"], "status": tested["status"]}
                        if tested and tested["auth"] == auth else None)
            rules = rules_for(form["access"], form["prefix"], form["rules_allow"], form["rules_approve"])
            svc = app.registry.add(form["name"], form["base_url"], auth, form["access"], rules,
                                   form["rate_per_minute"], [a for a in form["agents"] if a in AGENTS], key,
                                   owner=name, verified=verified, reserved=set(SERVICES))
        except ServiceError as e:
            return render(name, info, error=e.message, form=form, status=400)
        log(name, "service_added", service=svc["name"], base_url=svc["base_url"], key_last4=svc["key_last4"],
            agents=svc["agents"], method=svc["auth_label"], access=svc["access"], verified=bool(verified))
        return redirect(f"/services?done=added:{svc['name']}", code=303)

    def change(service, action):
        name, info = require_owner()
        check_csrf()
        svc = app.registry.all().get(service)
        if svc is None:
            abort(404)
        if not can_manage(name, info, svc):
            log(name, "service_change_denied", service=service, change=action)
            abort(403)
        if action == "delete":
            app.registry.delete(service)
        else:
            app.registry.set_enabled(service, action == "enable")
        log(name, f"service_{action}d" if action != "delete" else "service_deleted", service=service)
        return redirect(f"/services?done={action}:{service}", code=303)

    @app.post("/services/<service>/access")
    def services_access(service):
        """擁有者在網頁修改 agent 權限（agent 不能改）；寫稽核紀錄（修改前、修改後）。"""
        name, info = require_owner()
        check_csrf()
        svc = app.registry.all().get(service)
        if svc is None:
            abort(404)
        if not can_manage(name, info, svc) or svc.get("owner") is None:
            log(name, "service_change_denied", service=service, change="access")
            abort(403)
        if svc.get("state", "active") not in ("active", "needs_setup"):
            abort(409)
        try:
            before, after = app.registry.set_access(service, request.form.get("access", ""))
        except ServiceError as e:
            return render(name, info, error=e.message, status=400)
        log(name, "service_access_changed", service=service, before=before, after=after)
        return redirect(f"/services?done=access:{service}", code=303)

    @app.post("/services/<service>/enable")
    def services_enable(service):
        return change(service, "enable")

    @app.post("/services/<service>/disable")
    def services_disable(service):
        return change(service, "disable")

    @app.post("/services/<service>/delete")
    def services_delete(service):
        return change(service, "delete")
