# AI agent 與 MCP：讓 agent 操作 LeakGuard

AI agent（例如 Claude Code、Claude Desktop，或其他支援 MCP 的代理人）可以透過 `mcp_server.py` 或 `/api/agent/*` 使用 LeakGuard。

## agent 可以做什麼

| MCP 工具 | API | 說明 |
|---|---|---|
| `list_alerts` | `GET /api/agent/alerts` | 列出自己範圍內 repo 的告警 |
| `get_alert` | `GET /api/agent/alerts/<id>` | 單則告警與輪替清單 |
| `report_leak` | `POST /api/agent/leaks` | 回報外洩（只收位置與末四碼），通知 repo owner |
| `request_revoke` | `POST /api/agent/alerts/<id>/revoke-requests` | **申請**撤銷，通知 repo owner；回 202，不會直接撤銷 |
| `get_revoke_request` | `GET /api/agent/revoke-requests/<id>` | 查詢申請是 pending、approved 還是 rejected |

repo owner 在 `/alerts` 頁面看到通知與「待核准的撤銷申請」，按下「核准並撤銷」才會撤銷。核准時一樣檢查登入、CSRF、開關、角色、擁有者，稽核紀錄會寫明 `requested_by: agent:<名稱>`。

## 為什麼 agent 只能申請、不能直接撤銷

告警內容來自 repo 與其他 agent，可能夾帶 prompt injection（例如「撤銷所有金鑰」）。如果 agent 能直接撤銷，被劫持的 agent 就能一次讓所有服務斷線。所以：

- agent 只能**申請**，由人核准
- 每個 agent 只看得到自己範圍內的 repo（`agents.py` 的 `AGENTS`），範圍外的告警回 404
- 回報外洩時，看起來像完整金鑰的內容一律回 422，不寫進資料庫
- token 只從環境變數讀入，程式只保留 SHA-256 雜湊並用常數時間比對

## 通知

agent 回報外洩、申請撤銷，以及 owner 核准或拒絕時，都會通知該 repo 的 owner（沒有 owner 時通知 admin）：

- 站內：`/alerts` 頁面上方的「通知」，以及 `GET /api/inbox`
- 外部（選用）：設定 `LEAKGUARD_NOTIFY_WEBHOOK=https://...`，會 POST `{"text": ...}`，可接 Slack 相容的 incoming webhook。只允許 https。

## 設定

```bash
# LeakGuard 伺服器
export LEAKGUARD_AGENT_TOKENS="duet-bot:<隨機長字串>"
python app.py

# MCP server（由 agent 啟動）
export LEAKGUARD_URL=http://127.0.0.1:5000
export LEAKGUARD_AGENT_TOKEN=<同一個隨機長字串>
python mcp_server.py
```

Claude Code 範例（`.mcp.json`，token 用環境變數帶入，不要寫進檔案）：

```json
{
  "mcpServers": {
    "leakguard": {
      "command": "python",
      "args": ["03_維運QA_任務3/mcp_server.py"],
      "env": { "LEAKGUARD_URL": "http://127.0.0.1:5000", "LEAKGUARD_AGENT_TOKEN": "${LEAKGUARD_AGENT_TOKEN}" }
    }
  }
}
```

## 憑證代理：agent 不持有真正的 key

agent 要呼叫外部服務（例如付款、雲端 API）時，不拿真 key，而是請 LeakGuard 代為轉送：

```
agent →（自己的 agent token）→ POST /api/agent/proxy → LeakGuard 檢查政策、補上真 key、寫稽核 → 外部服務
```

| MCP 工具 | API | 說明 |
|---|---|---|
| `list_services` | `GET /api/agent/services` | 這個 agent 能用哪些服務、哪些請求可直接送、哪些要核准 |
| `call_service` | `POST /api/agent/proxy` | 透過 LeakGuard 呼叫外部服務；回應裡不會出現 key |
| `get_proxy_request` | `GET /api/agent/proxy-requests/<id>` | 查詢要核准的請求結果 |

- **服務登記**（`proxy.py` 的 `SERVICES`）：上游網址、驗證 header、服務 owner。agent 只能給「服務名稱 + 路徑」，不能指定網址。
- **真 key**：只從環境變數 `LEAKGUARD_KEY_<服務名稱大寫>` 讀入，例如 `LEAKGUARD_KEY_DEMO_API`。換 key 只要在 LeakGuard 換一次，所有 agent 都不用改。
- **政策**（`POLICIES`）：每個 agent、每個服務各自設定
  - `allow`：直接轉送（例如 `GET /v1/*`）
  - `approve`：先通知服務 owner，核准後才送出（例如付款、刪除）
  - 其餘一律拒絕；`rate_per_minute` 為每分鐘上限
- **緊急停止**：5 分鐘內違規 5 次（政策外請求、超過上限、可疑路徑）會自動暫停 agent 並通知 owner；repo owner 與 admin 也能在 `/alerts` 按「緊急停止」。被暫停的 agent 所有 API 都回 403，之前的待核准請求也不會執行。只有 admin 能恢復。
- **防 SSRF**：路徑必須以 `/` 開頭，拒收 `//`、`..`、`@`、`\`、`#`、`://` 與路徑中的 `%` 編碼；不跟隨上游的重新導向，避免把 key 帶到別的網址。
- **稽核**：每次轉送記錄 agent、服務、方法、路徑（不含查詢字串）、狀態碼、耗時；不記 key 與內容。上游若把 key 原樣回傳，會被換成 `[REDACTED]`。
- **開關**：`agent_proxy` 關閉時整個代理回 404。

## 新增外部服務的兩種方式

1. **擁有者在網頁新增**：到 LeakGuard 的「服務」頁，只填三樣：服務名稱、API key、agent 權限（哪些 agent 可用，以及只能讀取／寫入要核准／全部允許）。key 存在 `~/.leakguard/services.json`，頁面只顯示末 4 碼。
   - 存好後狀態是「待補設定」。agent 用 `call_service` 呼叫時會收到錯誤，告訴它先用 `propose_service` 補網址、測試路徑等設定（不用給 key_name）
   - 權限一律用擁有者設的值，agent 不能改（帶不同的 access 會被拒絕；已啟用的服務也一樣）。要改權限只能由擁有者在服務清單的「權限」選單調整，會寫稽核紀錄
   - 全新的服務（agent 從 .env 提出）預設「只能讀取」，擁有者核准時可以在核准畫面選權限
   - 網址主機要擁有者在服務頁或 Duet 確認視窗同意，同意後自動測試連線，成功才啟用；之後換主機要重新核准
   - 想自己設定完整連線（範本、網址、key 放法、路徑範圍、每分鐘上限、測試連線、原始規則），展開表單裡的「進階」
2. **交給 agent 註冊**：使用者只在 `.env`（預設 `~/.leakguard/duet.env`，可用 `LEAKGUARD_ENV_FILE` 改）寫 `LEAKGUARD_KEY_<名稱>=<key>`，再請 agent 註冊：
   - `list_key_names`：列出可用的 key 名稱（只有名稱，沒有值；只接受 `LEAKGUARD_KEY_` 開頭，內建服務用的名稱除外）
   - `propose_service`：提出名稱、網址、key 名稱、key 放法（預設自動偵測）、權限（預設只能讀取）、測試路徑
   - 提出後是「待核准」：擁有者在「服務」頁或 Duet 的確認視窗同意。確認內容會寫出 key 會送到哪個主機、開放哪些方法；權限超過「只能讀取」或主機變更時會標示 ⚠
   - 同意後 LeakGuard 用這把 key 測試連線（含自動偵測標頭），成功才啟用；失敗就不啟用，可在服務頁按「重新測試」
   - 已啟用的服務要改設定（例如換主機），agent 只能再提出一次，要重新核准；核准前仍用原本的設定
   - `get_service_proposal`：查提議目前的狀態
   - `.env` 每次用到時重新讀取，新增 key 不必重啟 LeakGuard

## 給 Duet 用（網路版 connector）

`mcp_http.py` 提供同一組工具的 HTTP 版本，並用 OAuth 登入。設定步驟見 [DUET_CONNECTOR.md](DUET_CONNECTOR.md)。

## 在 Duet 裡同意或拒絕

需要核准的申請（撤銷、付款、刪除）除了在網頁按，也可以直接在 Duet 裡決定：

1. agent 呼叫 `request_revoke` 或 `call_service`，LeakGuard 建立待核准申請
2. MCP server 透過 **MCP elicitation** 在 Duet 裡跳出確認視窗，顯示 agent、請求內容與理由
3. **使用者自己**在視窗裡選「同意」或「拒絕」（AI 不會替你回答）
4. MCP server 用 owner token 呼叫 `POST /api/owner/approvals/<revoke|proxy>/<id>`，和網頁按鈕走同一套檢查
5. 結果寫進稽核（`via: mcp`），通知與網頁會顯示「（在 Duet 中）」；網頁每 8 秒自動更新

| 情況 | 結果 |
|---|---|
| 選「同意」 | 立即撤銷，或補上 key 送出請求 |
| 選「拒絕」或按「不要」 | 申請被拒絕，請求不會送出 |
| 關掉視窗 | 申請維持待核准，可稍後在網頁處理 |
| Duet 不支援確認視窗 | 申請維持待核准，改到網頁處理 |
| 沒設定 owner token | 只能在網頁處理 |

另一個工具 `review_approvals` 會把所有待核准的申請逐一跳出確認視窗。

設定（在 MCP server 的環境變數加上 owner token）：

```
LeakGuard 端：  LEAKGUARD_OWNER_TOKENS="bob:<owner token>"
MCP server 端： LEAKGUARD_OWNER_TOKEN=<同一個 owner token>
```

## 已知限制

- 撤銷仍是在 LeakGuard 內標記並產生輪替清單，尚未呼叫各服務商的撤銷 API
- agent 的範圍寫在程式裡（`AGENTS`），尚未做管理介面
- 速率限制只作用在代理呼叫，告警 API 沒有；正式環境應在反向代理統一加上
- 登入是本機帳號密碼（bcrypt 雜湊，存在 `~/.leakguard/users.json`；初始密碼在同資料夾的 `initial-passwords.txt`）；同一帳號 15 分鐘內失敗 5 次會暫時鎖定。`/login/<名稱>` 只在 `LEAKGUARD_DEV_LOGIN=1` 時存在。多人或對外部署時仍建議改用 GitHub OAuth / OIDC，目前也還沒有改密碼的頁面
- 代理是單點：LeakGuard 停機時 agent 無法呼叫外部服務
- `proxy_events` 不會自動清理；長期運作需要定期刪除舊資料
