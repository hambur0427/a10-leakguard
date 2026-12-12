"""「測試連線」與自動偵測認證方式：只在設定服務時跑一次，結果存下來之後固定用。

流程：
1. 先不帶 key 打測試路徑當基準，必須回 401/403（不帶 key 也成功的路徑不能拿來判斷）；
   Meta（Graph / Threads / Instagram API）缺 token 時回 400 + OAuth 錯誤，也算「需要 key」，其他 400 不算
2. 再依序只試標頭類方式，只送到使用者填的主機，第一個回 2xx 就採用並停止
3. 網址參數不自動試（key 會進網址與 log），使用者明確選了才測
4. 每次送出都遵守每分鐘上限；結果與 log 都不含 key
"""
import ipaddress
import json
import socket
import threading
import time
from collections import defaultdict, deque
from urllib.parse import urlsplit

from proxy import apply_auth, safe_url
from service_registry import ServiceError, auth_label, check_base_url, check_key, check_rate, is_public_ip

# 自動偵測依序嘗試的標頭類方式（不含網址參數）
CANDIDATES = [
    {"type": "header", "header": "Authorization", "format": "Bearer {key}"},
    {"type": "header", "header": "x-api-key", "format": "{key}"},
    {"type": "header", "header": "x-apikey", "format": "{key}"},
    {"type": "header", "header": "Authorization", "format": "token {key}"},
    {"type": "header", "header": "api-key", "format": "{key}"},
    {"type": "header", "header": "Authorization", "format": "{key}"},
]


class RateGate:
    """每個主機每分鐘最多送幾次測試請求。"""

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self._sent = defaultdict(deque)
        self._lock = threading.Lock()

    def take(self, host, rate):
        with self._lock:
            now, sent = self.clock(), self._sent[host]
            while sent and now - sent[0] >= 60:
                sent.popleft()
            if len(sent) >= rate:
                return False
            sent.append(now)
            return True


# Meta 的 OAuth 錯誤代碼：102 session、104 需要 access token、190 token 無效或過期、2500 需要有效的 token
META_TOKEN_ERROR_CODES = {102, 104, 190, 2500}


def is_meta_oauth_error(status, body):
    """不帶 key 時回 400，且內容是 Meta 的 OAuth 錯誤（缺少或無效的 token）→ 代表這條路徑需要 key。

    只認 {"error": {"type": "OAuthException", ...}} 或 error.code 是上面的代碼；其他 400 一律不算。
    """
    if status != 400 or not body:
        return False
    try:
        data = json.loads(body[:65536].decode("utf-8", errors="replace"))
    except ValueError:
        return False
    error = data.get("error") if isinstance(data, dict) else None
    if not isinstance(error, dict):
        return False
    if error.get("type") == "OAuthException":
        return True
    code = error.get("code")
    if isinstance(code, str) and code.isdigit():
        code = int(code)
    return isinstance(code, int) and not isinstance(code, bool) and code in META_TOKEN_ERROR_CODES


def resolve_public(host):
    """主機名稱解析出的位址都必須是公開位址（避免打到本機或內網）。"""
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except OSError:
        raise ServiceError("找不到這個主機，請確認網址") from None
    for info in infos:
        if not is_public_ip(ipaddress.ip_address(info[4][0].split("%")[0])):
            raise ServiceError("不能指向本機或區域網路")


def probe(forward, gate, base_url, test_path, key, rate, auth=None, host_check=resolve_public):
    """auth=None → 自動偵測（只試標頭類）；否則只測指定的方式。

    回傳 {"ok", "message", "auth", "auth_label", "attempts": [{"label", "status"}]}，不含 key。
    """
    base_url, key, rate = check_base_url(base_url), check_key(key), check_rate(rate)
    test_path = (test_path or "").strip()
    if not test_path:
        raise ServiceError("沒有填測試路徑，無法測試或自動偵測；請填一條要 key 才會成功的路徑")
    url = safe_url(base_url, test_path)
    if url is None:
        raise ServiceError("測試路徑要以 / 開頭，且不能有 .. % # @ 等字元")
    host = urlsplit(base_url).hostname
    host_check(host)

    attempts = []

    baseline = {}

    def send(label, method):
        if not gate.take(host, rate):
            return "rate"
        target, headers = (url, {}) if method is None else apply_auth({"auth": method}, key, url)
        try:
            status, _, body = forward("GET", target, {**headers, "User-Agent": "LeakGuard-probe"}, None)
        except (OSError, ValueError):
            status, body = None, b""
        attempts.append({"label": label, "status": status})
        if method is None:
            baseline["meta_oauth"] = is_meta_oauth_error(status, body)   # 只看不帶 key 那次的內容
        return status

    def result(ok, message, method=None):
        return {"ok": ok, "message": message, "auth": method, "auth_label": method and auth_label(method),
                "attempts": attempts}

    limited = f"已達每分鐘上限（{rate} 次），請一分鐘後再試"
    base = send("不帶 key（基準）", None)
    if base == "rate":
        return result(False, limited)
    if base is None:
        return result(False, "連不到服務，請確認網址")
    if 200 <= base < 300:
        return result(False, f"不帶 key 也回 {base}：這條路徑不需要認證，不能用來測試或偵測，請換一條需要 key 的路徑")
    if base not in (401, 403) and not baseline.get("meta_oauth"):
        return result(False, f"不帶 key 回 {base}：要回 401 或 403（或 Meta 的 OAuth 錯誤）才能判斷，請確認測試路徑")

    for method in ([auth] if auth else CANDIDATES):
        status = send(auth_label(method), method)
        if status == "rate":
            return result(False, limited + "（目前試過的方式都沒成功）")
        if isinstance(status, int) and 200 <= status < 300:
            return result(True, f"連線成功：使用 {auth_label(method)}（回 {status}）", method)
    if auth:
        return result(False, "標頭或 key 可能填錯")
    return result(False, "標頭或 key 可能填錯：常見的標頭都試過了，請到服務 API 文件的 Authentication 段落確認後手動選擇")
