"""帳號密碼登入：bcrypt、session cookie、CSRF、登出、失敗鎖定、開發旗標。"""
import json
import os
import re
import shutil

import pytest

import auth
import flags
from app import USERS, create_app

HERE = os.path.dirname(__file__)


@pytest.fixture
def auth_dir(tmp_path):
    return tmp_path / "home" / ".leakguard"


@pytest.fixture
def make_app(tmp_path, monkeypatch, auth_dir):
    path = tmp_path / "flags.json"
    shutil.copy(os.path.join(HERE, "flags.json"), path)
    monkeypatch.setattr(flags, "FLAGS_PATH", str(path))
    monkeypatch.delenv("LEAKGUARD_DEV_LOGIN")             # 正式環境的預設：沒有開發旗標

    def make(**kw):
        return create_app(secret_key="test-only-key", database_path=tmp_path / "auth.sqlite3",
                          agent_tokens="", notify_hook=lambda u, p: None, service_keys={},
                          auth_dir=str(auth_dir), **kw)
    return make


@pytest.fixture
def app(make_app):
    return make_app()


def passwords(auth_dir):
    with open(auth_dir / auth.INITIAL_FILE, encoding="utf8") as f:
        return dict(line.rstrip("\n").split("\t") for line in f if line and not line.startswith("#"))


def csrf_of(client):
    html = client.get("/login").get_data(as_text=True)
    return re.search(r'name="csrf" value="([0-9a-f]+)"', html).group(1)


def sign_in(app, auth_dir, name="bob", password=None, next_url=None):
    c = app.test_client()
    data = {"csrf": csrf_of(c), "username": name,
            "password": passwords(auth_dir)[name] if password is None else password}
    if next_url:
        data["next"] = next_url
    return c, c.post("/login", data=data)


# ---------- 初始密碼與雜湊 ----------
def test_initial_passwords_are_random_and_stored_as_bcrypt(app, auth_dir):
    pw = passwords(auth_dir)
    assert set(pw) == set(USERS)
    assert len(set(pw.values())) == len(USERS) and all(len(p) >= 20 for p in pw.values())
    with open(auth_dir / auth.HASH_FILE, encoding="utf8") as f:
        hashes = json.load(f)
    assert set(hashes) == set(USERS)
    for name, h in hashes.items():
        assert h.startswith("$2b$") and pw[name] not in h


def test_restart_keeps_the_same_passwords(make_app, auth_dir):
    make_app()
    first = passwords(auth_dir)
    app = make_app()
    assert passwords(auth_dir) == first
    assert sign_in(app, auth_dir)[1].status_code == 303


def test_files_live_outside_the_repo(app, auth_dir):
    assert not os.path.abspath(auth_dir).startswith(os.path.abspath(os.path.join(HERE, "..")))


def test_default_folder_is_under_home(monkeypatch):
    monkeypatch.delenv("LEAKGUARD_AUTH_DIR")
    assert auth.default_dir() == os.path.join(os.path.expanduser("~"), ".leakguard")


# ---------- 登入、登出 ----------
def test_login_page_and_successful_login(app, auth_dir):
    c = app.test_client()
    html = c.get("/login").get_data(as_text=True)
    assert 'type="password"' in html and "登出" not in html
    c, r = sign_in(app, auth_dir)
    assert r.status_code == 303 and r.headers["Location"] == "/alerts"
    page = c.get("/alerts").get_data(as_text=True)
    assert "bob" in page and "登出" in page


def test_session_cookie_is_httponly_and_samesite(app, auth_dir):
    _, r = sign_in(app, auth_dir)
    cookie = r.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie
    assert passwords(auth_dir)["bob"] not in cookie


def test_wrong_password_and_unknown_user_look_the_same(app, auth_dir):
    _, r1 = sign_in(app, auth_dir, password="wrong-password-123")
    _, r2 = sign_in(app, auth_dir, name="nobody", password="wrong-password-123")
    assert r1.status_code == r2.status_code == 401
    assert "帳號或密碼錯誤" in r1.get_data(as_text=True) and "帳號或密碼錯誤" in r2.get_data(as_text=True)


def test_login_needs_csrf(app, auth_dir):
    c = app.test_client()
    c.get("/login")
    r = c.post("/login", data={"username": "bob", "password": passwords(auth_dir)["bob"]})
    assert r.status_code == 403
    assert c.get("/alerts").status_code == 401


def test_session_is_renewed_on_login(app, auth_dir):
    c = app.test_client()
    before = csrf_of(c)
    c.post("/login", data={"csrf": before, "username": "bob", "password": passwords(auth_dir)["bob"]})
    with c.session_transaction() as s:
        assert s["user"] == "bob" and s["csrf"] != before


def test_logout(app, auth_dir):
    c, _ = sign_in(app, auth_dir)
    with c.session_transaction() as s:
        token = s["csrf"]
    assert c.post("/logout").status_code == 403                 # 沒有 CSRF token 不能登出（避免被惡意頁面登出）
    r = c.post("/logout", data={"csrf": token})
    assert r.status_code == 303 and r.headers["Location"] == "/login"
    assert c.get("/alerts").status_code == 401


def test_browser_is_sent_to_login_page(app, auth_dir):
    c = app.test_client()
    r = c.get("/services", headers={"Accept": "text/html"})
    assert r.status_code == 302 and r.headers["Location"] == "/login?next=/services"
    assert c.get("/services").status_code == 401                # API 呼叫仍回 401
    c, r = sign_in(app, auth_dir, next_url="/services")
    assert r.headers["Location"] == "/services"


@pytest.mark.parametrize("bad", ["https://evil.example/", "//evil.example/x", "/\\evil.example", "javascript:x"])
def test_next_cannot_leave_the_site(app, auth_dir, bad):
    _, r = sign_in(app, auth_dir, next_url=bad)
    assert r.headers["Location"] == "/alerts"


def test_csrf_still_protects_forms_after_login(app, auth_dir):
    c, _ = sign_in(app, auth_dir)
    assert c.post("/alerts/1/revoke").status_code == 403


def test_overlong_password_is_rejected():
    store = auth.PasswordStore.__new__(auth.PasswordStore)
    assert store.check("bob", "x" * 100) is False


# ---------- 連續失敗鎖定 ----------
def test_account_is_locked_after_five_failures(app, auth_dir):
    for _ in range(auth.MAX_FAILS):
        assert sign_in(app, auth_dir, password="wrong-password-123")[1].status_code == 401
    _, r = sign_in(app, auth_dir)                                 # 密碼正確也要等
    assert r.status_code == 429 and "15 分鐘" in r.get_data(as_text=True)
    assert sign_in(app, auth_dir, name="chen")[1].status_code == 303   # 其他帳號不受影響
    actions = [e["action"] for e in app.store.get_audit()]
    assert "login_locked" in actions and actions.count("login_failed") == auth.MAX_FAILS


def test_lock_ends_after_the_window(app, auth_dir, monkeypatch):
    for _ in range(auth.MAX_FAILS):
        sign_in(app, auth_dir, password="wrong-password-123")
    real = auth.time.time
    monkeypatch.setattr(auth.time, "time", lambda: real() + auth.FAIL_WINDOW + 1)
    assert sign_in(app, auth_dir)[1].status_code == 303


def test_success_clears_earlier_failures(app, auth_dir):
    for _ in range(auth.MAX_FAILS - 1):
        sign_in(app, auth_dir, password="wrong-password-123")
    assert sign_in(app, auth_dir)[1].status_code == 303
    for _ in range(auth.MAX_FAILS - 1):
        sign_in(app, auth_dir, password="wrong-password-123")
    assert sign_in(app, auth_dir)[1].status_code == 303


def test_many_failures_from_one_address_are_limited(app, auth_dir):
    for i in range(auth.IP_MAX_FAILS):
        sign_in(app, auth_dir, name=f"guess{i}", password="wrong-password-123")
    assert sign_in(app, auth_dir)[1].status_code == 429


# ---------- 密碼不外流 ----------
def test_passwords_never_appear_in_pages_or_log(app, auth_dir):
    pw = passwords(auth_dir)
    c, _ = sign_in(app, auth_dir, name="alice")
    sign_in(app, auth_dir, password="wrong-password-123")
    pages = "".join(c.get(p).get_data(as_text=True) for p in ("/alerts", "/services", "/admin/audit"))
    log_text = json.dumps(app.store.get_audit(), ensure_ascii=False)
    for secret in [*pw.values(), "wrong-password-123"]:
        assert secret not in pages and secret not in log_text


# ---------- 開發旗標 ----------
def test_dev_login_is_off_by_default(app):
    assert app.test_client().get("/login/bob").status_code == 404


def test_dev_login_only_with_the_flag(make_app, monkeypatch):
    assert make_app(dev_login=True).test_client().get("/login/bob").status_code == 200
    monkeypatch.setenv("LEAKGUARD_DEV_LOGIN", "1")
    assert make_app().test_client().get("/login/bob").status_code == 200
    monkeypatch.setenv("LEAKGUARD_DEV_LOGIN", "true")              # 只有明確的 1 才算打開
    assert make_app().test_client().get("/login/bob").status_code == 404
