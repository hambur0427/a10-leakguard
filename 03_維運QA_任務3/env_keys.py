"""從 .env 讀 key：agent 只能用「名稱」引用，永遠拿不到值。

- 只接受 LEAKGUARD_KEY_<名稱> 這種名稱，agent 無法引用 agent token、連線密碼等其他設定
- 內建服務（proxy.py）已經在用的名稱不能拿來註冊新服務
- 每次查詢都重新讀檔：使用者在 .env 新增 key 後不必重啟 LeakGuard
- 檔案位置：LEAKGUARD_ENV_FILE，預設 ~/.leakguard/duet.env；環境變數裡的同名值優先
"""
import os
import re

KEY_NAME_RE = re.compile(r"^LEAKGUARD_KEY_[A-Z0-9_]{1,60}$")


def env_file():
    return os.environ.get("LEAKGUARD_ENV_FILE") or os.path.join(os.path.expanduser("~"), ".leakguard", "duet.env")


def _read_file():
    values = {}
    try:
        with open(env_file(), encoding="utf8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                if line.startswith("export "):
                    line = line[7:].strip()
                name, _, value = line.partition("=")
                value = value.strip()
                if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
                    value = value[1:-1]
                values[name.strip()] = value
    except FileNotFoundError:
        pass
    return values


def _reserved():
    from proxy import SERVICES, key_env_name        # 延後匯入，避免循環
    return {key_env_name(n) for n in SERVICES}


def usable(name):
    return isinstance(name, str) and bool(KEY_NAME_RE.match(name)) and name not in _reserved()


def names():
    """目前可引用的 key 名稱（只有名稱，沒有值）。"""
    found = {n for n, v in _read_file().items() if v} | {n for n, v in os.environ.items() if v}
    return sorted(n for n in found if usable(n))


def lookup(name):
    """取 key 的值；只給 LeakGuard 自己補 key 時用，絕不回傳給 agent。"""
    if not usable(name):
        return None
    return os.environ.get(name) or _read_file().get(name) or None
