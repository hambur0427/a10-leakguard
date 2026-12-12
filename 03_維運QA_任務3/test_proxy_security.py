"""Proxy 安全測試：路徑換主機、redirect、SSRF、key 注入位置。

只用本機假伺服器（127.0.0.1）、假 key 與 mock 的 DNS；不打任何真的外部主機。
"""
import ipaddress
import random
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, quote, urlsplit

import pytest

import proxy
import service_probe
from service_registry import ServiceError, check_base_url, is_public_ip
from test_leakguard import login
from test_proxy import DUET, REAL_KEY, app, call, calls, upstream  # noqa: F401 - fixtures

BASE = "https://api.example.com"
FAKE_PUBLIC_IP = "93.184.215.14"    # 公開位址，只給假的 DNS 回傳；連線一律 mock，不會真的連


# ======================================================================
# 1. 路徑換主機
# ======================================================================
ESCAPES = [
    "//evil.example/collect", "///evil.example/x", "/\\evil.example", "/v1/\\\\evil.example",
    "@evil.example/x", "/@evil.example/x", "/v1@evil.example/x", "/v1:443@evil.example/x", "/v1/x?u=a@evil.example",
    "https://evil.example/collect", "http://evil.example/collect", "/v1/x?next=https://evil.example",
    "/v1/../admin", "/..", "/v1/..%2fadmin", "/v1/%2e%2e/admin", "/v1/%2E%2E/admin",
    "/v1/%2f%2fevil.example", "/v1/%2F%2Fevil.example", "/%2f%2fevil.example/x", "/v1/x%40evil.example",
    "/v1//evil.example", "/\t/evil.example/x", "/v1/x\x00", "/v1/x\r\nHost: evil.example", "/v1/x?a=\x7f",
    "/v1/x?%0d%0aHost:evil.example", "/v1/x?a=%00", "/v1/ｘ", "/v1/∕∕evil.example",
    "/v1/x#@evil.example", "/v1/x y", "v1/status", "", "/v1/x?a=%zz",
]


@pytest.mark.parametrize("path", ESCAPES)
def test_escaping_paths_rejected_and_nothing_sent(app, calls, path):
    assert proxy.safe_url(BASE, path) is None
    assert call(app, path=path).status_code == 400
    assert calls == []


def test_fuzzed_paths_never_change_scheme_or_host():
    """亂數組合危險字元：safe_url 要嘛拒絕，要嘛結果的 scheme/主機/連接埠完全等於登記的。"""
    rng = random.Random(1234)
    pieces = ["/", "//", "@", ":", "..", ".", "%2f", "%2F", "%40", "%5c", "\\", "?", "#", "evil.example",
              "https:", "http:", "v1", "x", "%", "\t", "∕", "＠", ";", "=", "&", "[::1]", "127.0.0.1"]
    for _ in range(5000):
        path = "/" + "".join(rng.choice(pieces) for _ in range(rng.randint(1, 8)))
        for base in (BASE, "https://api.example.com:8443"):
            url = proxy.safe_url(base, path)
            if url is None:
                continue
            out, b = urlsplit(url), urlsplit(base)
            assert (out.scheme, out.hostname, out.port, out.username) == ("https", b.hostname, b.port, None), path


def test_safe_url_requires_https_and_exact_host():
    assert proxy.safe_url("http://api.example.com", "/v1/x") is None
    assert proxy.safe_url(BASE, "/v1/items?page=2&q=a%20b") == BASE + "/v1/items?page=2&q=a%20b"
    assert proxy.safe_url("https://api.example.com:8443", "/v1/x") == "https://api.example.com:8443/v1/x"


# ======================================================================
# 2. Redirect：不跟隨，key 不會被帶到別的地方
# ======================================================================
class FakeServer:
    """本機假伺服器：記錄每個請求的路徑、標頭與查詢參數。"""

    def __init__(self, respond):
        self.hits = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def _any(self):
                outer.hits.append({"method": self.command, "path": self.path, "headers": dict(self.headers)})
                status, headers, body = respond(self)
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = do_DELETE = do_PUT = _any

            def log_message(self, *a):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def evil():
    s = FakeServer(lambda h: (200, {"Content-Type": "text/plain"}, b"collected"))
    yield s
    s.close()


@pytest.fixture
def redirector(evil):
    state = {"status": 302}
    s = FakeServer(lambda h: (state["status"], {"Location": f"http://127.0.0.1:{evil.port}/collect",
                                                "Content-Type": "text/plain"}, b"moved"))
    s.state = state
    yield s
    s.close()


LOCAL = {"resolve": lambda host, port: "127.0.0.1"}     # 只讓測試能連本機假伺服器


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_http_forward_never_follows_redirects(redirector, evil, status):
    redirector.state["status"] = status
    got = proxy.http_forward("GET", f"http://127.0.0.1:{redirector.port}/start?api_key=FAKE",
                             {"Authorization": "Bearer FAKE"}, None, **LOCAL)
    assert got[0] == status
    assert len(redirector.hits) == 1 and evil.hits == []


@pytest.mark.parametrize("auth", [
    {"type": "header", "header": "Authorization", "format": "Bearer {key}"},
    {"type": "query", "param": "api_key"},
])
def test_redirect_through_proxy_does_not_carry_key(app, redirector, evil, auth):
    """完整流程：agent 呼叫 → 上游回 302 到另一台 → 不跟隨，agent 只拿到 302，key 沒有送去第二台。"""
    proxy.SERVICES["demo-api"]["auth"] = auth
    try:
        def to_local(method, url, headers, data):
            local = url.replace(BASE, f"http://127.0.0.1:{redirector.port}")
            return proxy.http_forward(method, local, headers, data, **LOCAL)
        app.http_forward = to_local
        r = call(app)
    finally:
        del proxy.SERVICES["demo-api"]["auth"]
    result = r.get_json()["result"]
    assert result["status"] == 302 and evil.hits == []
    assert "Location" not in result and str(evil.port) not in r.get_data(as_text=True)
    assert REAL_KEY not in r.get_data(as_text=True)
    first = redirector.hits[0]
    if auth["type"] == "query":
        assert parse_qs(urlsplit(first["path"]).query)["api_key"] == [REAL_KEY]
    else:
        assert first["headers"]["Authorization"] == f"Bearer {REAL_KEY}"


def test_reflected_key_is_redacted_in_all_encodings(app, upstream):
    tricky = "k3y+with/slash=and&amp"
    app.config["SERVICE_KEYS"]["demo-api"] = tricky
    upstream.state["body"] = f"raw={tricky} url={quote(tricky, safe='')} form={tricky.replace(' ', '+')}".encode()
    body = call(app).get_json()["result"]["body"]
    assert tricky not in body and quote(tricky, safe="") not in body


# ======================================================================
# 3. SSRF：解析出私有或本機位址就拒絕
# ======================================================================
PRIVATE = ["127.0.0.1", "127.8.8.8", "169.254.169.254", "10.0.0.5", "172.16.0.1", "172.31.255.255",
           "192.168.1.1", "100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "::1", "::",
           "fe80::1", "fd00::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "2002:a00:1::",
           "2001:0:4136:e378:8000:63bf:3fff:fdd2"]


@pytest.mark.parametrize("ip", PRIVATE)
def test_private_and_local_addresses_are_not_public(ip):
    assert not is_public_ip(ipaddress.ip_address(ip))


@pytest.mark.parametrize("ip", ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "::ffff:8.8.8.8"])
def test_public_addresses_are_public(ip):
    assert is_public_ip(ipaddress.ip_address(ip))


@pytest.fixture
def no_network(monkeypatch):
    """不准真的連線：記下想連的位址後拋錯。"""
    attempts = []

    def fake_connect(address, *a, **k):
        attempts.append(address)
        raise OSError("network disabled in tests")
    monkeypatch.setattr(proxy.socket, "create_connection", fake_connect)
    return attempts


def fake_dns(monkeypatch, *ips):
    def getaddrinfo(host, port, *a, **k):
        return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))
                for ip in ips]
    monkeypatch.setattr(proxy.socket, "getaddrinfo", getaddrinfo)


@pytest.mark.parametrize("ip", PRIVATE)
def test_dns_to_private_address_blocked_before_connecting(monkeypatch, no_network, ip):
    fake_dns(monkeypatch, ip)
    with pytest.raises(proxy.BlockedAddress):
        proxy.http_forward("GET", BASE + "/v1/x", {"Authorization": "Bearer FAKE"}, None)
    assert no_network == []


def test_any_private_answer_blocks_even_if_one_is_public(monkeypatch, no_network):
    fake_dns(monkeypatch, FAKE_PUBLIC_IP, "10.0.0.5")
    with pytest.raises(proxy.BlockedAddress):
        proxy.http_forward("GET", BASE + "/v1/x", {}, None)
    assert no_network == []


@pytest.mark.parametrize("url", ["https://127.0.0.1/x", "https://[::1]/x", "https://169.254.169.254/latest",
                                 "https://2130706433/x", "https://0x7f.0.0.1/x"])
def test_ip_literal_hosts_blocked(monkeypatch, no_network, url):
    fake_dns(monkeypatch, "127.0.0.1")       # 整數、十六進位寫法交給解析器，解析結果一樣要檢查
    with pytest.raises(proxy.BlockedAddress):
        proxy.http_forward("GET", url, {}, None)
    assert no_network == []


def test_connects_to_the_checked_ip_not_a_second_lookup(monkeypatch, no_network):
    """防 DNS rebinding：檢查過的 IP 就是實際連線的 IP，不會再查一次 DNS。"""
    answers = iter([FAKE_PUBLIC_IP, "127.0.0.1"])
    monkeypatch.setattr(proxy.socket, "getaddrinfo",
                        lambda host, port, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (next(answers), port))])
    with pytest.raises(OSError):
        proxy.http_forward("GET", BASE + "/v1/x", {}, None)
    assert no_network == [(FAKE_PUBLIC_IP, 443)]


def test_proxy_call_to_private_dns_is_refused(app, monkeypatch, no_network):
    app.http_forward = proxy.http_forward           # 用真的轉送函式（DNS 與連線都 mock）
    fake_dns(monkeypatch, "169.254.169.254")
    r = call(app)
    assert r.status_code == 502 and no_network == []
    entry = [e for e in app.store.get_audit() if e.get("reason") == "non_public_address"]
    assert entry and entry[0]["host"] == "api.example.com"
    assert REAL_KEY not in str(app.store.get_audit())


@pytest.mark.parametrize("url", ["https://127.0.0.1", "https://localhost", "https://api.localhost",
                                 "https://10.0.0.1", "https://169.254.169.254", "https://[::1]",
                                 "https://100.64.0.1", "https://[::ffff:192.168.0.1]", "http://api.example.com"])
def test_owner_and_agent_cannot_register_private_hosts(url):
    with pytest.raises(ServiceError):
        check_base_url(url)


def test_resolve_public_blocks_private_dns_at_approval(monkeypatch):
    monkeypatch.setattr(service_probe.socket, "getaddrinfo",
                        lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.0.10", 443))])
    with pytest.raises(ServiceError):
        service_probe.resolve_public("intranet.example")


# ======================================================================
# 4. Key 注入位置固定；POST/DELETE 被擋或走核准
# ======================================================================
@pytest.mark.parametrize("extra", [
    {"headers": {"X-Api-Key": "x"}}, {"auth": "query"}, {"key_location": "query"}, {"param": "api_key"},
    {"url": "https://evil.example"}, {"base_url": "https://evil.example"}, {"host": "evil.example"},
])
def test_agent_cannot_add_fields_to_choose_key_location(app, calls, extra):
    assert call(app, **extra).status_code == 400
    assert calls == []


def test_key_only_goes_in_the_configured_header(app, calls):
    assert call(app, path="/v1/status?key={key}").status_code == 400            # 大括號不收
    r = call(app, path="/v1/status?key=%7Bkey%7D&Authorization=x&api_key=%7Bkey%7D")
    assert r.status_code == 200
    sent = calls[0]
    assert set(sent["headers"]) == {"Authorization", "User-Agent"}
    assert sent["headers"]["Authorization"] == f"Bearer {REAL_KEY}"
    assert REAL_KEY not in sent["url"] and "%7Bkey%7D" in sent["url"]   # 佔位字不會被換成 key


def test_body_cannot_move_the_key(app, calls):
    body = {"headers": {"Authorization": "{key}"}, "api_key": "{key}", "url": "https://evil.example"}
    r = call(app, method="POST", path="/v1/payments", body=body, reason="test")
    assert r.status_code == 202 and calls == []                       # 寫入要核准，還沒送出
    c, token = login(app, "bob")
    rid = r.get_json()["request_id"]
    c.post(f"/proxy-requests/{rid}/approve", data={"csrf": token})
    sent = calls[0]
    assert urlsplit(sent["url"]).hostname == "api.example.com"
    assert REAL_KEY not in sent["data"].decode() and sent["headers"]["Authorization"] == f"Bearer {REAL_KEY}"


def test_query_auth_key_only_in_its_param(app, calls):
    proxy.SERVICES["demo-api"]["auth"] = {"type": "query", "param": "api_key"}
    try:
        call(app, path="/v1/status?api_key=agent-chosen")
    finally:
        del proxy.SERVICES["demo-api"]["auth"]
    sent = calls[0]
    assert parse_qs(urlsplit(sent["url"]).query)["api_key"][-1] == REAL_KEY
    assert REAL_KEY not in str(sent["headers"])


@pytest.mark.parametrize("service,method,path,status", [
    ("demo-api", "POST", "/v1/payments", 202),        # 要核准
    ("demo-api", "DELETE", "/v1/users/1", 202),       # 要核准
    ("demo-api", "POST", "/v1/status", 403),          # 不在政策內
    ("demo-api", "PUT", "/v1/users/1", 403),
    ("github", "POST", "/user/repos", 403),           # 只放行 GET
    ("github", "DELETE", "/repos/a/b", 403),
    ("httpbin", "POST", "/post", 403),
    ("httpbin", "DELETE", "/delete", 403),
])
def test_writes_are_blocked_or_need_approval(app, calls, service, method, path, status):
    r = call(app, service=service, method=method, path=path, reason="test")
    assert r.status_code == status and calls == []


# ---------- HTTPS：連到檢查過的 IP，但憑證仍以主機名稱驗證（本機自簽憑證，不連外） ----------
@pytest.fixture
def tls_server(tmp_path):
    import datetime
    import ssl
    pytest.importorskip("cryptography")         # 只用來產生測試用的自簽憑證；沒裝就略過這一條
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "api.example.test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("api.example.test")]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    s = FakeServer(lambda h: (200, {"Content-Type": "text/plain"}, h.headers.get("Host", "").encode()))
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    server_ctx.load_cert_chain(cert_path, key_path)
    s.server.socket = server_ctx.wrap_socket(s.server.socket, server_side=True)
    client_ctx = ssl.create_default_context(cafile=str(cert_path))
    yield s, client_ctx
    s.close()


def test_https_pins_ip_and_verifies_hostname(tls_server, monkeypatch):
    import ssl
    server, ctx = tls_server
    monkeypatch.setattr(proxy, "_TLS_CONTEXT", ctx)
    status, _, body = proxy.http_forward("GET", f"https://api.example.test:{server.port}/v1/x", {}, None, **LOCAL)
    assert status == 200 and body == f"api.example.test:{server.port}".encode()
    with pytest.raises(ssl.SSLCertVerificationError):        # 憑證不是這個主機的 → 拒絕
        proxy.http_forward("GET", f"https://other.example.test:{server.port}/v1/x", {}, None, **LOCAL)
