"""LeakGuard 的 Duet connector：同一組 MCP 工具，改用 HTTP（streamable HTTP）＋ OAuth 登入。

Duet（Claude）只能連「網路上的」MCP server，所以要：
1. 在本機跑這個程式（預設 127.0.0.1:8000）
2. 用 tunnel（例如 Cloudflare Tunnel）給它一個公開的 https 網址
3. 在 Claude 的「設定 → Connectors → 新增自訂 connector」貼上 <公開網址>/mcp

第一次連線時，Claude 會打開 LeakGuard 的授權頁，輸入「連線密碼」並按「允許」才會連上。

環境變數：
    LEAKGUARD_PUBLIC_URL          公開網址，例如 https://xxx.trycloudflare.com
    LEAKGUARD_CONNECTOR_PASSWORD  授權頁要輸入的連線密碼（只存 scrypt 雜湊）
    LEAKGUARD_URL / LEAKGUARD_AGENT_TOKEN / LEAKGUARD_OWNER_TOKEN  與 mcp_server.py 相同
"""
import hashlib
import hmac
import html
import os
import secrets
import time
from urllib.parse import urlsplit

from mcp.server.auth.provider import (AccessToken, AuthorizationCode, AuthorizationParams, AuthorizeError,
                                      RefreshToken, TokenError, construct_redirect_uri)
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse

import mcp_server

SCOPE = "leakguard"
ACCESS_TTL = 3600               # access token 1 小時
REFRESH_TTL = 30 * 24 * 3600    # refresh token 30 天
CODE_TTL = 300                  # 授權碼 5 分鐘
LOGIN_TTL = 600                 # 授權頁 10 分鐘內要完成
MAX_TRIES = 5                   # 同一個授權頁最多輸錯 5 次


class LeakGuardOAuth:
    """最小的 OAuth 授權伺服器：資料放在記憶體，重啟後 Duet 需要重新連線一次。"""

    def __init__(self, public_url, password):
        self.public_url = public_url.rstrip("/")
        self.salt = secrets.token_bytes(16)
        self.password_hash = self._hash(password)
        self.clients, self.logins, self.codes, self.access, self.refresh = {}, {}, {}, {}, {}

    # ---- 用戶端註冊（Claude 會自動註冊） ----
    async def get_client(self, client_id):
        return self.clients.get(client_id)

    async def register_client(self, client_info: OAuthClientInformationFull):
        self.clients[client_info.client_id] = client_info

    # ---- 授權：先導到 LeakGuard 的授權頁 ----
    async def authorize(self, client, params: AuthorizationParams):
        login_id = secrets.token_urlsafe(24)
        self.logins[login_id] = {"client_id": client.client_id, "client_name": client.client_name or "AI 助理",
                                 "params": params, "expires": time.time() + LOGIN_TTL, "tries": 0}
        return f"{self.public_url}/connect?login={login_id}"

    def pending_login(self, login_id):
        login = self.logins.get(login_id or "")
        if login is None or login["expires"] < time.time():
            self.logins.pop(login_id or "", None)
            return None
        return login

    def _hash(self, password):
        # 密碼用 scrypt＋隨機 salt 存，不用一般雜湊
        return hashlib.scrypt(password.encode(), salt=self.salt, n=2 ** 14, r=8, p=1)

    def check_password(self, password):
        return hmac.compare_digest(self._hash(password), self.password_hash)

    def finish_login(self, login_id, allow):
        """使用者在授權頁按了允許或拒絕；回傳要導回 Claude 的網址。"""
        login = self.logins.pop(login_id)
        params = login["params"]
        if not allow:
            return construct_redirect_uri(str(params.redirect_uri), error="access_denied", state=params.state)
        code = secrets.token_urlsafe(32)
        self.codes[code] = AuthorizationCode(
            code=code, scopes=params.scopes or [SCOPE], expires_at=time.time() + CODE_TTL,
            client_id=login["client_id"], code_challenge=params.code_challenge,
            redirect_uri=params.redirect_uri, redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
            resource=params.resource, subject="owner")
        return construct_redirect_uri(str(params.redirect_uri), code=code, state=params.state)

    # ---- 換 token ----
    async def load_authorization_code(self, client, authorization_code):
        code = self.codes.get(authorization_code)
        if code is None or code.client_id != client.client_id or code.expires_at < time.time():
            return None
        return code

    def _issue(self, client_id, scopes, resource):
        access, refresh = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        now = int(time.time())
        self.access[access] = AccessToken(token=access, client_id=client_id, scopes=scopes,
                                          expires_at=now + ACCESS_TTL, resource=resource, subject="owner")
        self.refresh[refresh] = RefreshToken(token=refresh, client_id=client_id, scopes=scopes,
                                             expires_at=now + REFRESH_TTL, resource=resource, subject="owner")
        return OAuthToken(access_token=access, token_type="Bearer", expires_in=ACCESS_TTL,
                          refresh_token=refresh, scope=" ".join(scopes))

    async def exchange_authorization_code(self, client, authorization_code):
        if self.codes.pop(authorization_code.code, None) is None:
            raise TokenError("invalid_grant", "authorization code already used")
        return self._issue(client.client_id, authorization_code.scopes, authorization_code.resource)

    async def load_refresh_token(self, client, refresh_token):
        token = self.refresh.get(refresh_token)
        if token is None or token.client_id != client.client_id or (token.expires_at or 0) < time.time():
            return None
        return token

    async def exchange_refresh_token(self, client, refresh_token, scopes):
        self.refresh.pop(refresh_token.token, None)          # 每次換新，舊的作廢
        return self._issue(client.client_id, scopes or refresh_token.scopes, refresh_token.resource)

    async def load_access_token(self, token):
        access = self.access.get(token)
        if access is None or (access.expires_at or 0) < time.time():
            return None
        return access

    async def revoke_token(self, token):
        self.access.pop(token.token, None)
        self.refresh.pop(token.token, None)
        for store in (self.access, self.refresh):
            for key in [k for k, v in store.items() if v.client_id == token.client_id]:
                store.pop(key)


CONNECT_PAGE = """<!doctype html><html lang="zh-Hant"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>連接 LeakGuard</title>
<style>
 body{{margin:0;min-height:100vh;display:grid;place-items:center;background:#f6f7f9;color:#101828;
  font-family:"Noto Sans TC","Microsoft JhengHei",system-ui,sans-serif}}
 .card{{background:#fff;border:1px solid #e4e7ec;border-radius:14px;padding:28px;width:min(420px,92vw)}}
 .mark{{width:34px;height:34px;border-radius:9px;background:#101828;color:#fff;display:grid;place-items:center;font-weight:700}}
 h1{{font-size:20px;margin:16px 0 6px}} p{{color:#667085;line-height:1.6;margin:0 0 16px}}
 ul{{color:#344054;padding-left:20px;line-height:1.8;margin:0 0 18px}}
 label{{font-size:13px;font-weight:600}} input{{width:100%;box-sizing:border-box;margin:6px 0 4px;padding:10px 12px;
  border:1px solid #d0d5dd;border-radius:8px;font:inherit}}
 .err{{color:#b42318;font-size:13px;min-height:20px}}
 .row{{display:flex;gap:10px;justify-content:flex-end;margin-top:10px}}
 button{{font:inherit;font-weight:600;border-radius:8px;padding:9px 18px;border:1px solid #e4e7ec;background:#fff;cursor:pointer}}
 button.primary{{background:#101828;border-color:#101828;color:#fff}}
</style>
<form class="card" method="post" action="/connect">
 <div class="mark">L</div>
 <h1>{client} 想要連接 LeakGuard</h1>
 <p>允許後，它可以：</p>
 <ul><li>查看與回報外洩告警</li><li>透過 LeakGuard 呼叫外部服務（拿不到真正的 key）</li>
  <li>送出撤銷、付款等申請：<b>每一筆都會先問你</b></li></ul>
 <input type="hidden" name="login" value="{login}">
 <label for="pw">連線密碼</label>
 <input id="pw" name="password" type="password" autocomplete="current-password" autofocus>
 <div class="err">{error}</div>
 <div class="row"><button name="action" value="deny">拒絕</button><button class="primary" name="action" value="allow">允許</button></div>
</form></html>"""

DONE_PAGE = """<!doctype html><html lang="zh-Hant"><meta charset="utf-8"><title>LeakGuard</title>
<body style="font-family:system-ui,sans-serif;display:grid;place-items:center;min-height:90vh;color:#667085">{text}</body></html>"""


def build_server(public_url=None, password=None):
    public_url = (public_url or os.environ.get("LEAKGUARD_PUBLIC_URL", "http://127.0.0.1:8000")).rstrip("/")
    password = password or os.environ.get("LEAKGUARD_CONNECTOR_PASSWORD")
    if not password or len(password) < 12:
        raise SystemExit("請設定 LEAKGUARD_CONNECTOR_PASSWORD（至少 12 個字元）")
    oauth = LeakGuardOAuth(public_url, password)
    host = urlsplit(public_url).netloc
    server = MCPServer(
        "leakguard", instructions=mcp_server.server.instructions, auth_server_provider=oauth,
        auth=AuthSettings(issuer_url=public_url, resource_server_url=f"{public_url}/mcp",
                          client_registration_options=ClientRegistrationOptions(
                              enabled=True, valid_scopes=[SCOPE], default_scopes=[SCOPE]),
                          revocation_options=RevocationOptions(enabled=True),
                          required_scopes=[SCOPE], validate_token_resource=False))
    for tool in (mcp_server.list_alerts, mcp_server.get_alert, mcp_server.report_leak, mcp_server.request_revoke,
                 mcp_server.get_revoke_request, mcp_server.list_services, mcp_server.call_service,
                 mcp_server.get_proxy_request, mcp_server.review_approvals, mcp_server.list_key_names,
                 mcp_server.propose_service, mcp_server.get_service_proposal):
        server.add_tool(tool)

    def page(login_id, client, error=""):
        return HTMLResponse(CONNECT_PAGE.format(client=html.escape(client), login=html.escape(login_id),
                                                error=html.escape(error)))

    @server.custom_route("/connect", methods=["GET"])
    async def connect_form(request: Request):
        login_id = request.query_params.get("login", "")
        login = oauth.pending_login(login_id)
        if login is None:
            return HTMLResponse(DONE_PAGE.format(text="這個連線頁已過期，請回到 Claude 重新連線。"), status_code=400)
        return page(login_id, login["client_name"])

    @server.custom_route("/connect", methods=["POST"])
    async def connect_submit(request: Request):
        form = await request.form()
        login_id = str(form.get("login", ""))
        login = oauth.pending_login(login_id)
        if login is None:
            return HTMLResponse(DONE_PAGE.format(text="這個連線頁已過期，請回到 Claude 重新連線。"), status_code=400)
        if form.get("action") != "allow":
            return RedirectResponse(oauth.finish_login(login_id, allow=False), status_code=302)
        if not oauth.check_password(str(form.get("password", ""))):
            login["tries"] += 1
            if login["tries"] >= MAX_TRIES:
                return RedirectResponse(oauth.finish_login(login_id, allow=False), status_code=302)
            return page(login_id, login["client_name"], f"密碼不對（還可以再試 {MAX_TRIES - login['tries']} 次）")
        return RedirectResponse(oauth.finish_login(login_id, allow=True), status_code=302)

    security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[host, "127.0.0.1:*", "localhost:*"],
        allowed_origins=[public_url, "https://claude.ai", "https://claude.com"])
    return server, oauth, security


def build_app(public_url=None, password=None):
    server, oauth, security = build_server(public_url, password)
    return server.streamable_http_app(transport_security=security), oauth


if __name__ == "__main__":
    import uvicorn
    app, _ = build_app()
    uvicorn.run(app, host="127.0.0.1", port=int(os.environ.get("LEAKGUARD_CONNECTOR_PORT", "8000")))
