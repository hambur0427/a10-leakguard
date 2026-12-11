# 讓 Duet 使用 LeakGuard

Duet 只能連「網路上的」MCP server。做法是在自己電腦上跑 LeakGuard 和 connector，
再用 Cloudflare Tunnel 給 connector 一個公開的 https 網址，最後在 Claude 加上自訂 connector。

```
Duet（Claude 雲端）→ https://xxx.trycloudflare.com/mcp → Cloudflare Tunnel → 本機 connector（:8000）→ 本機 LeakGuard（:5000）
```

所有指令都在 `03_維運QA_任務3` 資料夾、用 PowerShell 執行。

## 1. 安裝 Cloudflare Tunnel（只需一次）

```powershell
winget install --id Cloudflare.cloudflared
```

裝完後重新開一個 PowerShell 視窗。

## 2. 準備三組密碼（只需一次）

每行執行一次，記下輸出：

```powershell
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

| 名稱 | 用途 |
|---|---|
| agent token | Duet 以 agent `duet-bot` 的身分使用 LeakGuard |
| owner token | 你在 Duet 確認視窗按「同意／拒絕」後，用來告訴 LeakGuard |
| 連線密碼 | 第一次連線時，在 LeakGuard 授權頁輸入 |

這三組都只放在你自己電腦的環境變數，不會交給 Duet。

## 3. 啟動（每次使用時，開三個 PowerShell 視窗）

**視窗 A：LeakGuard**

```powershell
$env:LEAKGUARD_AGENT_TOKENS="duet-bot:<agent token>"; $env:LEAKGUARD_OWNER_TOKENS="bob:<owner token>"; $env:LEAKGUARD_KEY_DEMO_API="<服務的真 key>"; python app.py
```

**視窗 B：Tunnel**（畫面會出現 `https://xxxx.trycloudflare.com`，複製下來）

```powershell
cloudflared tunnel --url http://127.0.0.1:8000
```

**視窗 C：connector**（把 `<公開網址>` 換成視窗 B 的網址）

```powershell
$env:LEAKGUARD_PUBLIC_URL="<公開網址>"; $env:LEAKGUARD_CONNECTOR_PASSWORD="<連線密碼>"; $env:LEAKGUARD_AGENT_TOKEN="<agent token>"; $env:LEAKGUARD_OWNER_TOKEN="<owner token>"; python mcp_http.py
```

## 4. 在 Claude 加上 connector（每個公開網址一次）

1. Claude → 設定 → Connectors → 新增自訂 connector
2. 名稱填 `LeakGuard`，網址填 `<公開網址>/mcp`
3. 按「連接」，會打開 LeakGuard 的授權頁 → 輸入連線密碼 → 按「允許」
4. 在 Duet 裡啟用 LeakGuard connector

> 免費的 quick tunnel 每次啟動網址都不一樣，網址變了就要在 Claude 更新 connector 網址並重新連接。
> 想要固定網址，可以用 Cloudflare 帳號建立 named tunnel。

## 5. 在 Duet 裡使用

直接講要做的事，例如：

- 「LeakGuard 有哪些告警？」
- 「用 LeakGuard 查 demo-api 的 /v1/status」→ 直接送出
- 「用 LeakGuard 幫 order 42 退款」→ Duet 跳出確認視窗，你選同意或拒絕
- 「看一下 LeakGuard 有哪些等我核准的申請」→ 逐一跳出確認視窗

如果 Duet 沒有跳出確認視窗，申請會維持「待核准」，可以在 `http://127.0.0.1:5000/alerts` 上處理。

## 授權方式

- connector 用 OAuth：Claude 自動註冊 → 打開授權頁 → 你輸入連線密碼並按「允許」→ Claude 拿到 token
- access token 1 小時、refresh token 30 天，每次更新都換新的；同一個授權頁輸錯 5 次就作廢
- connector 重啟後 token 會失效，需要在 Claude 重新連接一次
