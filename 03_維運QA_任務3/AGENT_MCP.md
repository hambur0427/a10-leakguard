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

## 已知限制

- 撤銷仍是在 LeakGuard 內標記並產生輪替清單，尚未呼叫各服務商的撤銷 API
- agent 的範圍寫在程式裡（`AGENTS`），尚未做管理介面
- 沒有速率限制；正式環境應在反向代理加上
