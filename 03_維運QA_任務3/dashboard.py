"""Read-only admin dashboard; use B's store contract when persistence is available."""
from statistics import median

from flask import abort, render_template

import flags


def register_dashboard(app, current_user):
    @app.get("/admin/dashboard")
    def admin_dashboard():
        name, info = current_user()
        if info["role"] != "admin":
            abort(403)

        # Queries return fresh snapshots. Never cache worker-local store results.
        store = getattr(app, "store", None)
        revoked = store.list_revoked() if store is not None else [
            alert for alert in app.alerts if alert["status"] == "revoked"
        ]
        durations = [alert["revoke_duration_seconds"] for alert in revoked]
        config = flags.load_flags()
        flag_states = [
            {
                "name": flag,
                "enabled": config[flag].get("enabled", False),
                "rollout": config[flag].get("rollout", 100),
                "effective": flags.is_on(flag, name, config),
            }
            for flag in ("one_click_revoke", "severity_notify")
        ]
        response = app.make_response(render_template(
            "admin_dashboard.html", user=name, role="admin", nav="dashboard",
            revoke_count=len(durations),
            median_seconds=median(durations) if durations else None,
            flag_states=flag_states, persistent=store is not None,
        ))
        response.headers["Cache-Control"] = "no-store"
        return response
