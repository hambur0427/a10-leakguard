"""帳號密碼登入：bcrypt 雜湊、session cookie、CSRF、連續失敗暫時鎖定。

- 密碼雜湊存在 repo 以外：預設 ~/.leakguard/users.json（LEAKGUARD_AUTH_DIR 可改資料夾）
- 第一次啟動時替每個使用者產生隨機初始密碼，明碼只寫進同資料夾的 initial-passwords.txt
- /login/<使用者> 只在開發旗標 LEAKGUARD_DEV_LOGIN=1 時存在，預設關閉
"""
import json
import os
import secrets
import tempfile
import threading
import time
from datetime import timedelta

import bcrypt
from flask import abort, jsonify, redirect, render_template, request, session

HASH_FILE = "users.json"
INITIAL_FILE = "initial-passwords.txt"
MAX_FAILS = 5                 # 同一帳號 15 分鐘內失敗 5 次 → 暫時鎖定
IP_MAX_FAILS = 20             # 同一來源 15 分鐘內失敗 20 次 → 暫時鎖定
FAIL_WINDOW = 15 * 60
MAX_PASSWORD_BYTES = 72       # bcrypt 只看前 72 bytes；更長的直接拒絕
SESSION_HOURS = 8


def default_dir():
    return os.environ.get("LEAKGUARD_AUTH_DIR") or os.path.join(os.path.expanduser("~"), ".leakguard")


def _write_private(path, text):
    """先寫暫存檔再換名，並盡量限制只有本人可讀。"""
    folder = os.path.dirname(path)
    os.makedirs(folder, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=".tmp-")
    with os.fdopen(fd, "w", encoding="utf8", newline="\n") as f:
        f.write(text)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


class PasswordStore:
    def __init__(self, folder, users, rounds=None):
        self.folder = folder
        self.hash_path = os.path.join(folder, HASH_FILE)
        self.initial_path = os.path.join(folder, INITIAL_FILE)
        self.rounds = rounds or int(os.environ.get("LEAKGUARD_BCRYPT_ROUNDS", "12"))
        self._lock = threading.Lock()
        self._ensure(users)
        # 帳號不存在時也做一次同樣成本的比對，回應時間不洩漏帳號是否存在
        self._dummy = bcrypt.hashpw(secrets.token_bytes(16), bcrypt.gensalt(self.rounds))

    def _load(self):
        try:
            with open(self.hash_path, encoding="utf8") as f:
                return json.load(f)
        except FileNotFoundError:
            return {}

    def _ensure(self, users):
        """還沒有密碼的使用者：產生隨機初始密碼，雜湊存進 users.json，明碼附加到 initial-passwords.txt。"""
        with self._lock:
            hashes = self._load()
            missing = [u for u in users if u not in hashes]
            if not missing:
                return
            created = {u: secrets.token_urlsafe(15) for u in missing}
            for u, pw in created.items():
                hashes[u] = bcrypt.hashpw(pw.encode(), bcrypt.gensalt(self.rounds)).decode()
            try:
                with open(self.initial_path, encoding="utf8") as f:
                    old = f.read()
            except FileNotFoundError:
                old = ("# LeakGuard 初始密碼（只在第一次產生時寫入）\n"
                       "# 登入頁：http://127.0.0.1:5050/login\n"
                       "# 請妥善保管；不要 commit、不要貼到聊天或文件裡\n")
            lines = "".join(f"{u}\t{pw}\n" for u, pw in created.items())
            _write_private(self.initial_path, old + lines)
            _write_private(self.hash_path, json.dumps(hashes, ensure_ascii=False, indent=2))

    def check(self, name, password):
        pw = (password or "").encode()
        if not pw or len(pw) > MAX_PASSWORD_BYTES:
            return False
        stored = self._load().get(name)
        if stored is None:
            bcrypt.checkpw(pw, self._dummy)
            return False
        return bcrypt.checkpw(pw, stored.encode())


NEXT_PAGES = ("/alerts", "/services", "/flags", "/admin/dashboard", "/admin/audit", "/admin/metrics")


def safe_next(target):
    """登入後只導回固定幾個站內頁面，避免被拿來導向別的網站。"""
    path = target.split("?", 1)[0] if isinstance(target, str) else ""
    if path in NEXT_PAGES:
        return path
    return "/alerts"


def register_auth(app, users, log, check_csrf, dev_login=False, auth_dir=None):
    app.passwords = PasswordStore(auth_dir or default_dir(), users)
    app.config["DEV_LOGIN"] = bool(dev_login)
    app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=SESSION_HOURS)

    def client_ip():
        return request.remote_addr or "unknown"

    def locked(name):
        since = time.time() - FAIL_WINDOW
        return (app.store.count_events(f"login:{name}", ["login_fail"], since) >= MAX_FAILS
                or app.store.count_events(f"login-ip:{client_ip()}", ["login_fail"], since) >= IP_MAX_FAILS)

    def page(error=None, status=200, name=""):
        session.setdefault("csrf", secrets.token_hex(16))
        return render_template("login.html", csrf=session["csrf"], error=error, username=name,
                               next=safe_next(request.values.get("next"))), status

    @app.get("/login")
    def login_page():
        if session.get("user") in users:
            return redirect(safe_next(request.args.get("next")))
        return page()

    @app.post("/login")
    def login_submit():
        check_csrf()
        name = (request.form.get("username") or "").strip().lower()[:64]
        password = request.form.get("password") or ""
        if locked(name):
            log(name or "-", "login_locked", ip=client_ip())
            return page("登入失敗次數太多，請 15 分鐘後再試", 429, name)
        if name in users and app.passwords.check(name, password):
            app.store.clear_events(f"login:{name}", "login_fail")
            session.clear()                                  # 換新 session，避免 session fixation
            session.permanent = True
            session["user"] = name
            session["csrf"] = secrets.token_hex(16)
            log(name, "login", ip=client_ip())
            return redirect(safe_next(request.form.get("next")), code=303)
        if name not in users:
            app.passwords.check(name, password)               # 帳號不存在也花一樣的時間
        now = time.time()
        app.store.record_event(f"login:{name}", "login_fail", now)
        app.store.record_event(f"login-ip:{client_ip()}", "login_fail", now)
        log(name or "-", "login_failed", ip=client_ip())
        return page("帳號或密碼錯誤", 401, name)

    @app.post("/logout")
    def logout():
        check_csrf()
        name = session.get("user")
        session.clear()
        if name:
            log(name, "logout")
        return redirect("/login", code=303)

    @app.get("/login/<name>")
    def dev_login_route(name):
        # 開發用捷徑：只在明確打開 LEAKGUARD_DEV_LOGIN=1 時存在
        if not app.config["DEV_LOGIN"] or name not in users:
            abort(404)
        session.clear()
        session["user"] = name
        session["csrf"] = secrets.token_hex(16)
        return jsonify(ok=True, user=name, role=users[name]["role"], dev_login=True)
