"""擁有者在網頁上新增的外部服務（不用改 proxy.py、不用重啟）。

- 設定與 key 存在 repo 以外：預設 ~/.leakguard/services.json，可用 LEAKGUARD_SERVICES_PATH 改位置
- 每次讀取都重新讀檔，所以新增、停用、刪除立即生效
- 對外只給 public()：key 只露末 4 碼
"""
import ipaddress
import json
import os
import re
import tempfile
import threading
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,30}$")
HEADER_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
PARAM_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
FORBIDDEN_HEADERS = {"host", "content-length", "content-type", "transfer-encoding", "connection", "user-agent",
                     "cookie", "x-forwarded-for", "x-forwarded-host"}

# 權限選項（白話）→ 規則；prefix 是服務 API 的路徑範圍，例如 /api/v3
ACCESS_LABELS = {
    "read": "只能讀取",
    "approve_writes": "可讀寫，但寫入要擁有者核准",
    "all": "全部允許",
    "custom": "自訂規則",
}

# 認證方式（白話）
AUTH_LABELS = {
    "auto": "自動偵測",
    "bearer": "Bearer token",
    "header": "API key 標頭",
    "query": "網址參數",
}

# 網頁下拉選單的範本：選了就全部填好
TEMPLATES = {
    "virustotal": {"label": "VirusTotal", "name": "virustotal", "base_url": "https://www.virustotal.com",
                   "auth_type": "header", "auth_header": "x-apikey", "rate_per_minute": 4,
                   "prefix": "/api/v3", "access": "read", "test_path": "/api/v3/ip_addresses/8.8.8.8"},
    "github": {"label": "GitHub", "name": "github-api", "base_url": "https://api.github.com",
               "auth_type": "bearer", "auth_header": "", "rate_per_minute": 30,
               "prefix": "", "access": "read", "test_path": "/user"},
}


# 權限由小到大；擁有者設定上限，agent 補設定時不能超過
ACCESS_ORDER = ("read", "approve_writes", "all")


def access_locked(svc):
    """已經存在的服務（擁有者在網頁新增的，或已核准啟用過的）：權限只能由擁有者在網頁修改。"""
    return svc is not None and ("key" in svc or svc.get("state", "active") in ("active", "needs_setup"))


def locked_access(svc, prefix=""):
    """擁有者設定的權限與對應規則；自訂規則的服務沿用原本的規則。"""
    access = svc.get("access") or svc.get("max_access") or "read"
    if access not in AGENT_ACCESS:
        return access, svc.get("rules")
    return access, rules_for(access, prefix)


def max_access_of(svc):
    """擁有者允許的最高權限：網頁「只填三樣」時設定；舊資料用當時的權限，自訂規則視為全部允許。"""
    cap = svc.get("max_access") or svc.get("access") or "read"
    return cap if cap in ACCESS_ORDER else "all"


AGENT_ACCESS = ("read", "approve_writes", "all")


class ServiceError(ValueError):
    """表單內容有誤；訊息會顯示在頁面上。"""

    def __init__(self, message):
        super().__init__(message)
        self.message = str(message)


def default_path():
    return os.environ.get("LEAKGUARD_SERVICES_PATH") or os.path.join(
        os.path.expanduser("~"), ".leakguard", "services.json")


# ---------- 規則 ----------
def check_pattern(pattern):
    if not pattern.startswith("/") or any(c in pattern for c in "\\#% ") or ".." in pattern:
        raise ServiceError(f"路徑要以 / 開頭，且不能有 \\ # % .. 或空白：{pattern}")
    return pattern


def parse_rules(text, required=True):
    rules = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 2:
            raise ServiceError(f"規則格式應為「方法 路徑」：{line}")
        method = parts[0].upper()
        if method not in METHODS:
            raise ServiceError(f"不支援的方法：{parts[0]}")
        rules.append([method, check_pattern(parts[1])])
    if required and not rules:
        raise ServiceError("至少要有一條放行規則")
    return rules


def normalize_prefix(prefix):
    prefix = (prefix or "").strip().rstrip("/")
    if prefix:
        check_pattern(prefix)
        if "*" in prefix or "?" in prefix:
            raise ServiceError("路徑範圍不能有 * 或 ?")
    return prefix


def rules_for(access, prefix="", custom_allow="", custom_approve=""):
    """把白話的權限選項轉成 {allow, approve} 規則。"""
    pattern = normalize_prefix(prefix) + "/*"
    if access == "read":
        return {"allow": [["GET", pattern]], "approve": []}
    if access == "approve_writes":
        return {"allow": [["GET", pattern]], "approve": [[m, pattern] for m in WRITE_METHODS]}
    if access == "all":
        return {"allow": [[m, pattern] for m in METHODS], "approve": []}
    if access == "custom":
        return {"allow": parse_rules(custom_allow), "approve": parse_rules(custom_approve, required=False)}
    raise ServiceError("請選擇權限")


# ---------- 認證方式 ----------
def make_auth(auth_type, header="", fmt="", param=""):
    """回傳固定的認證設定：{"type": "header", "header", "format"} 或 {"type": "query", "param"}。"""
    if auth_type == "bearer":
        return {"type": "header", "header": "Authorization", "format": "Bearer {key}"}
    if auth_type == "header":
        header = (header or "").strip()
        if not HEADER_RE.match(header) or header.lower() in FORBIDDEN_HEADERS:
            raise ServiceError("標頭名稱只能用英數與 -，且不能是 Host、Cookie 等標頭")
        fmt = (fmt or "").strip() or "{key}"
        if fmt.count("{key}") != 1 or fmt.replace("{key}", "").count("{") or \
                fmt.replace("{key}", "").count("}") or any(c in fmt for c in "\r\n"):
            raise ServiceError("標頭值必須剛好包含一次 {key}，例如 Bearer {key}")
        return {"type": "header", "header": header, "format": fmt}
    if auth_type == "query":
        param = (param or "").strip()
        if not PARAM_RE.match(param):
            raise ServiceError("網址參數名稱只能用英數與 _ . -")
        return {"type": "query", "param": param}
    raise ServiceError("請選擇認證方式")


def auth_label(auth):
    if auth["type"] == "auto":
        return "自動偵測（核准後測試時決定）"
    if auth["type"] == "query":
        return f"網址參數 {auth['param']}"
    if auth["header"] == "Authorization" and auth["format"] == "Bearer {key}":
        return "Authorization: Bearer"
    if auth["format"] == "{key}":
        return f"{auth['header']} 標頭"
    return f"{auth['header']}: {auth['format'].replace('{key}', '').strip()}"


# ---------- 網址與其他欄位 ----------
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def is_public_ip(ip):
    """只有公開的單播位址才算；本機、內網、link-local、CGNAT（100.64/10）、保留、群播都不算。
    IPv6 內含 IPv4 的寫法（::ffff:a.b.c.d、6to4、NAT64）依內含的 IPv4 判斷；Teredo 一律不算。"""
    if ip.version == 6:
        if ip.teredo:
            return False
        embedded = ip.ipv4_mapped or ip.sixtofour or (
            ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF) if ip in _NAT64 else None)
        if embedded is not None:
            return is_public_ip(embedded)
    return ip.is_global and not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
                                 or ip.is_multicast or ip.is_unspecified)


def check_base_url(url):
    parts = urlsplit((url or "").strip())
    if parts.scheme != "https" or not parts.hostname:
        raise ServiceError("網址必須是 https://")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ServiceError("網址不能包含帳密、查詢字串或 #")
    host = parts.hostname
    if host == "localhost" or host.endswith(".localhost") or host.endswith(".local"):
        raise ServiceError("不能指向本機或區域網路")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and not is_public_ip(ip):
        raise ServiceError("不能指向本機或區域網路")
    return f"https://{parts.netloc}{parts.path.rstrip('/')}"


def check_key(key):
    key = (key or "").strip()
    if len(key) < 8 or any(c in key for c in "\r\n "):
        raise ServiceError("請貼上 key（至少 8 個字元，不能有空白或換行）")
    return key


def check_rate(rate):
    try:
        rate = int(rate)
    except (TypeError, ValueError):
        raise ServiceError("每分鐘上限要是數字") from None
    if not 1 <= rate <= 600:
        raise ServiceError("每分鐘上限要在 1～600 之間")
    return rate


class ServiceRegistry:
    def __init__(self, path=None):
        self.path = path or default_path()
        self._lock = threading.Lock()

    def _load(self):
        try:
            with open(self.path, encoding="utf8") as f:
                return json.load(f)
        except FileNotFoundError:
            return {}

    def _save(self, data):
        folder = os.path.dirname(self.path)
        os.makedirs(folder, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=folder, prefix=".services-")
        with os.fdopen(fd, "w", encoding="utf8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, self.path)

    # ---- 讀取 ----
    def all(self):
        return self._load()

    def active(self, name):
        """啟用中的服務；agent 提出、還沒核准或測試失敗的不算。"""
        svc = self._load().get(name)
        return svc if svc and svc.get("enabled") and svc.get("state", "active") == "active" else None

    @staticmethod
    def _public_cfg(cfg):
        """設定欄位；「待補設定」的服務還沒有網址、key 放法與規則，這些欄位是 None。"""
        base_url, auth = cfg.get("base_url"), cfg.get("auth")
        return {"base_url": base_url, "host": urlsplit(base_url).hostname if base_url else None, "auth": auth,
                "auth_label": auth_label(auth) if auth else None, "access": cfg["access"],
                "access_label": ACCESS_LABELS[cfg["access"]], "rules": cfg.get("rules"),
                "rate_per_minute": cfg.get("rate_per_minute"), "test_path": cfg.get("test_path"),
                "prefix": cfg.get("prefix", "")}

    @classmethod
    def public(cls, name, svc):
        """可以顯示或回傳的欄位：不含完整 key（只有末 4 碼或 .env 裡的名稱）。"""
        out = {"name": name, **cls._public_cfg(svc), "agents": svc["agents"], "owner": svc.get("owner"),
               "enabled": svc["enabled"], "state": svc.get("state", "active"), "key_env": svc.get("key_env"),
               "key_last4": svc.get("key_last4"), "verified": svc.get("verified"), "message": svc.get("message"),
               "max_access": max_access_of(svc), "max_access_label": ACCESS_LABELS[max_access_of(svc)],
               "proposal": svc.get("proposal"), "created_at": svc["created_at"]}
        change = svc.get("pending_change")
        out["pending_change"] = {**cls._public_cfg(change), "key_env": change.get("key_env"),
                                 "proposal": change["proposal"]} if change else None
        return out

    # ---- 寫入 ----
    def add(self, name, base_url, auth, access, rules, rate, agents, key, owner, verified=None, reserved=()):
        """auth、rules 由呼叫端用 make_auth()、rules_for() 先檢查好。"""
        name = (name or "").strip().lower()
        if not NAME_RE.match(name):
            raise ServiceError("名稱只能用小寫英數與 -，2～31 個字元")
        if name in reserved:
            raise ServiceError("這個名稱已被內建服務使用")
        base_url, rate, key = check_base_url(base_url), check_rate(rate), check_key(key)
        if not agents:
            raise ServiceError("至少要選一個 agent")
        with self._lock:
            data = self._load()
            if name in data:
                raise ServiceError("已經有同名的服務")
            data[name] = {"base_url": base_url, "auth": auth, "access": access, "rules": rules,
                          "rate_per_minute": rate, "agents": sorted(agents), "owner": owner,
                          "enabled": True, "state": "active", "key": key, "key_last4": key[-4:],
                          "verified": verified, "created_at": datetime.now(timezone.utc).isoformat()}
            self._save(data)
            return self.public(name, data[name])

    def add_minimal(self, name, key, agents, access, owner, reserved=()):
        """只有名稱、key、agent 與權限上限的服務：狀態「待補設定」，由 agent 用 propose_service 補齊，
        網址主機要擁有者核准、測試連線成功後才啟用。"""
        name = (name or "").strip().lower()
        if not NAME_RE.match(name):
            raise ServiceError("名稱只能用小寫英數與 -，2～31 個字元")
        if name in reserved:
            raise ServiceError("這個名稱已被內建服務使用")
        key = check_key(key)
        if access not in ACCESS_ORDER:
            raise ServiceError("請選擇 agent 的權限")
        if not agents:
            raise ServiceError("至少要選一個 agent")
        with self._lock:
            data = self._load()
            if name in data:
                raise ServiceError("已經有同名的服務")
            data[name] = {"base_url": None, "auth": None, "access": access, "max_access": access, "rules": None,
                          "rate_per_minute": None, "test_path": None, "prefix": "", "agents": sorted(agents),
                          "owner": owner, "enabled": True, "state": "needs_setup", "key": key,
                          "key_last4": key[-4:], "verified": None,
                          "created_at": datetime.now(timezone.utc).isoformat()}
            self._save(data)
            return self.public(name, data[name])

    def set_access(self, name, access):
        """擁有者在網頁修改 agent 權限；回傳 (修改前, 修改後)。待核准的變更在核准時一律沿用這個值。"""
        if access not in AGENT_ACCESS:
            raise ServiceError("權限只能是只能讀取、寫入要核准、全部允許")
        with self._lock:
            data = self._load()
            if name not in data:
                raise KeyError(name)
            svc = data[name]
            before = svc.get("access") or svc.get("max_access") or "read"
            svc["access"] = access
            if "max_access" in svc or svc.get("state") == "needs_setup":
                svc["max_access"] = access
            if svc.get("base_url"):
                svc["rules"] = rules_for(access, svc.get("prefix", ""))
            self._save(data)
            return before, access

    def set_enabled(self, name, enabled):
        with self._lock:
            data = self._load()
            if name not in data:
                raise KeyError(name)
            data[name]["enabled"] = bool(enabled)
            self._save(data)

    def delete(self, name):
        with self._lock:
            data = self._load()
            if name not in data:
                raise KeyError(name)
            del data[name]
            self._save(data)

    # ---- agent 提出或補齊的服務設定 ----
    def propose(self, name, cfg, agent, reason, reserved=(), max_pending=5):
        """建立「待核准」的新服務，或替既有服務（含「待補設定」）建立「待核准的變更」。回傳 public()。

        cfg：base_url、auth、access、prefix、rules、rate_per_minute、test_path、key_env（已檢查過；
        既有服務用擁有者存的 key 時 key_env 是 None）。
        """
        name = (name or "").strip().lower()
        if not NAME_RE.match(name):
            raise ServiceError("名稱只能用小寫英數與 -，2～31 個字元")
        if name in reserved:
            raise ServiceError("這個名稱已被內建服務使用")
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            data = self._load()
            waiting = sum(1 for n, s in data.items() if n != name and (
                (s.get("state") == "pending" and s["proposal"]["agent"] == agent)
                or (s.get("pending_change") and s["pending_change"]["proposal"]["agent"] == agent)))
            if waiting >= max_pending:
                raise ServiceError(f"已有 {waiting} 個服務在等擁有者核准，請等處理後再提出")
            proposal = {"id": time.time_ns() // 1000, "agent": agent, "reason": reason, "created_at": now,
                        "requested_access": cfg["access"], "previous_host": None, "previous_base_url": None}
            old = data.get(name)
            if old is None or (old.get("state") in ("pending", "failed", "rejected") and "key" not in old):
                if not cfg.get("key_env"):
                    raise ServiceError("新的服務要提供 key_name（.env 裡的名稱）")
                data[name] = {**cfg, "agents": [agent], "owner": None, "enabled": False, "state": "pending",
                              "key_last4": None, "verified": None, "message": None, "proposal": proposal,
                              "created_at": now}
            else:
                if agent not in old["agents"]:
                    raise ServiceError("這個服務沒有開放給這個 agent")
                cap = max_access_of(old)
                owner_set = "key" in old or old.get("max_access")     # 擁有者在網頁新增的服務才有上限
                if owner_set and ACCESS_ORDER.index(cfg["access"]) > ACCESS_ORDER.index(cap):
                    raise ServiceError(f"權限不能超過擁有者設定的「{ACCESS_LABELS[cap]}」")
                if old.get("base_url"):
                    proposal["previous_host"] = urlsplit(old["base_url"]).hostname
                    proposal["previous_base_url"] = old["base_url"]
                old["pending_change"] = {**cfg, "proposal": proposal}
            self._save(data)
            return self.public(name, data[name])

    def find_proposal(self, proposal_id):
        """回傳 (名稱, 服務, 是否為變更)；找不到回 None。"""
        for name, svc in self._load().items():
            if svc.get("state") in ("pending", "failed") and svc.get("proposal", {}).get("id") == proposal_id:
                return name, svc, False
            change = svc.get("pending_change")
            if change and change["proposal"]["id"] == proposal_id:
                return name, svc, True
        return None

    def update(self, name, change):
        """在鎖內讀出服務、交給 change(svc) 修改後存回；change 回傳 False 代表刪除。"""
        with self._lock:
            data = self._load()
            if name not in data:
                raise KeyError(name)
            if change(data[name]) is False:
                del data[name]
            self._save(data)
            return data.get(name)
