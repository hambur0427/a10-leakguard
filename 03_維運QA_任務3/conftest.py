"""測試共用設定：資料一律放暫存資料夾，不碰 ~/.leakguard。"""
import pytest


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    monkeypatch.setenv("LEAKGUARD_SERVICES_PATH", str(tmp_path / "services.json"))
    monkeypatch.setenv("LEAKGUARD_AUTH_DIR", str(tmp_path / "auth"))
    monkeypatch.setenv("LEAKGUARD_ENV_FILE", str(tmp_path / "test.env"))   # agent 提出的服務從這裡讀 key
    monkeypatch.setenv("LEAKGUARD_BCRYPT_ROUNDS", "4")      # 測試用低成本，正式預設 12
    monkeypatch.setenv("LEAKGUARD_DEV_LOGIN", "1")          # 既有測試用 /login/<使用者> 快速登入
