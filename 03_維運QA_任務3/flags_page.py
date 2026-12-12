"""功能開關管理頁（/flags）：管理員在網頁上切換 ON/OFF、調整 rollout。

頁面與 JSON API（POST /admin/flags/<flag>）共用 change_flag()：同樣的權限檢查、寫回 flags.json、
寫稽核紀錄（誰、何時、哪個開關、從什麼改成什麼）。
"""
from flask import abort, jsonify, redirect, render_template, request, session

import flags

# 頁面上列出的開關（agent_proxy 仍可用 JSON API 切換）
PAGE_FLAGS = {
    "one_click_revoke": ("一鍵撤銷", "告警頁的「撤銷」按鈕，以及核准 agent 的撤銷申請"),
    "severity_notify": ("依嚴重度通知", "依嚴重度分級通知（高：即時、中：每日、低：每週）；關閉時不分級，全部即時通知"),
}


def register_flags_page(app, current_user, check_csrf, log):
    def require_admin(flag=None):
        """①登入 ②（寫入時）CSRF ③管理員；失敗一律在伺服器端拒絕。"""
        name, info = current_user()
        if request.method == "POST":
            check_csrf()
        if info["role"] != "admin":
            log(name, "flag_denied", flag=flag, via="web" if flag else "page")
            abort(403)
        return name, info

    def change_flag(name, flag, enabled=None, rollout=None, via="api"):
        """寫回 flags.json，並記下修改前後的值。ValueError 代表輸入不合法。"""
        current = flags.load_flags()
        if flag not in current:
            abort(404)
        before = {"enabled": bool(current[flag].get("enabled", False)), "rollout": current[flag].get("rollout", 100)}
        result = flags.set_flag(flag, enabled=enabled, rollout=rollout)
        after = {"enabled": result["enabled"], "rollout": result.get("rollout", 100)}
        log(name, "flag_set", flag=flag, before=before, after=after, via=via,
            enabled=after["enabled"], rollout=after["rollout"])
        return result

    def flag_rows(user=None):
        """開關目前的狀態；給 user 時多算出這個使用者實際是否適用（rollout 分組）。"""
        current = flags.load_flags()
        return [{"name": k, "label": label, "desc": desc,
                 "enabled": bool(current.get(k, {}).get("enabled", False)),
                 "rollout": current.get(k, {}).get("rollout", 100),
                 "owner": current.get(k, {}).get("owner"), "expires": current.get(k, {}).get("expires"),
                 "applies": flags.is_on(k, user, current) if user else None}
                for k, (label, desc) in PAGE_FLAGS.items()]

    app.flag_rows = flag_rows        # 告警頁上方也顯示（管理員可以直接切換）

    def history():
        entries = [e for e in app.store.get_audit() if e.get("action") == "flag_set" and "before" in e]
        return list(reversed(entries))[:15]

    @app.get("/flags")
    def flags_page():
        name, info = require_admin()
        return render_template("flags.html", nav="flags", user=name, role=info["role"], csrf=session["csrf"],
                               rows=flag_rows(), history=history(), labels={k: v[0] for k, v in PAGE_FLAGS.items()},
                               notice=session.pop("flag_notice", None), error=session.pop("flag_error", None))

    @app.post("/flags/<flag>")
    def flags_update(flag):
        name, _ = require_admin(flag)
        if flag not in PAGE_FLAGS:
            abort(404)
        if request.is_json:
            return update_json(name, flag)
        state = request.form.get("enabled")
        if state not in ("1", "0"):
            abort(400)
        try:
            result = change_flag(name, flag, enabled=state == "1", rollout=request.form.get("rollout", "").strip(),
                                 via="web")
        except ValueError:
            session["flag_error"] = f"{PAGE_FLAGS[flag][0]}：rollout 要是 0～100 的整數，沒有存檔"
            return redirect("/flags", code=303)
        session["flag_notice"] = (f"已儲存 {PAGE_FLAGS[flag][0]}：{'ON' if result['enabled'] else 'OFF'}，"
                                  f"rollout {result['rollout']}%，立即生效")
        return redirect("/flags", code=303)

    def update_json(name, flag):
        """toggle 與 rollout 滑桿用：只改送來的欄位，回傳存檔後的狀態；失敗回錯誤訊息讓前端彈回原狀。"""
        body = request.get_json(silent=True)
        if not isinstance(body, dict) or not body or set(body) - {"enabled", "rollout"}:
            return jsonify(error="只能修改 enabled 或 rollout"), 400
        enabled = body.get("enabled")
        if "enabled" in body and not isinstance(enabled, bool):
            return jsonify(error="enabled 要是 true 或 false"), 400
        if "rollout" in body and (body["rollout"] is None or isinstance(body["rollout"], bool)):
            return jsonify(error="rollout 要是 0～100 的整數"), 400
        try:
            result = change_flag(name, flag, enabled=enabled, rollout=body.get("rollout"), via="web")
        except (ValueError, TypeError, OverflowError):
            return jsonify(error="rollout 要是 0～100 的整數"), 400
        return jsonify(ok=True, flag=flag, label=PAGE_FLAGS[flag][0], enabled=result["enabled"],
                       rollout=result["rollout"])

    return change_flag
