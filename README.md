# LeakGuard — 作業 10 範例專案

```
00_三角色計畫.md          三個角色的步驟
01_PM_任務1/              團隊、責任表、issue 清單、時程
02_開發者_任務2/          安全設計、架構圖、dependabot.yml、ci.yml
03_維運QA_任務3/          假設、開關、Flask 範例、測試
```

## 執行

```bash
cd 03_維運QA_任務3
pip install -r requirements.txt
pytest -q                      # 跑測試（23 個）
SECRET_KEY=$(python3 -c "import secrets;print(secrets.token_hex(32))") python app.py
```

開啟 http://127.0.0.1:5000

## 截 ON 與 OFF 的畫面

1. 瀏覽器開 `/login/bob`，再開 `/alerts`：這是 **ON**，有「一鍵撤銷」按鈕，通知管道依嚴重度分級
2. 編輯 `flags.json`，把兩個 `enabled` 改成 `false`，重新整理 `/alerts`：這是 **OFF**，沒有按鈕，通知全部即時
3. 開關 OFF 時，用 curl 直接打撤銷 API，會得到 404，這是「伺服器端也被擋」的證據
4. 換 `/login/dana`（一般成員）與 `/login/chen`（別的 repo 負責人）比較差異

## 示範帳號

| 帳號 | 角色 | repo |
|---|---|---|
| alice | admin | 全部 |
| bob | repo_owner | team/api |
| chen | repo_owner | team/web |
| dana | member | 無 |

## 限制（誠實標示）

- 登入是簡化版，正式版規劃改用 GitHub OAuth / OIDC
- 告警、撤銷狀態與稽核使用 SQLite；同機 worker 必須設定相同的絕對資料庫路徑。支援單機小規模示範，不支援跨主機／網路磁碟共享或高寫入量；寫入以交易序列化，鎖定最多等待 10 秒。
- 「撤銷」只改狀態，未真的呼叫各服務的撤銷 API
- Dependabot 處理表是範本，需用你們 repo 的實際警示填寫

## SQLite 持久化（B，issue #22）

預設資料庫為 `03_維運QA_任務3/instance/leakguard.sqlite3`，與啟動工作目錄無關。
可用環境變數 `LEAKGUARD_DB_PATH` 設定持久化磁碟上的絕對路徑，或用
`create_app(database_path=...)` 指定測試檔案。同機所有 worker 要共用此檔案及固定的
`SECRET_KEY`，並限制資料庫目錄的存取權。容器部署需掛載持久化 volume。

只有 alerts 表沒有資料才建立五筆示範告警；重啟不補回缺少的告警、不重置
`created_at`。舊版程序記憶體沒有可自動還原的持久化來源；升級前需另行匯出需要保留的資料。
撤銷及成功稽核同一交易提交；重複或並行撤銷只有一次成功，其餘回 409。
資料存取使用 `app.store`，完整介面契約見 issue #22；查詢結果是快照，修改 dict 不會寫回。

`/admin/metrics` 每次從成功撤銷資料重算次數與中位數，不依賴 worker 記憶體。
耗時仍是「告警建立至成功撤銷」，不是 API 執行時間；未處理的示範告警放得越久，之後撤銷的耗時越大是此定義的自然結果。
成功撤銷後耗時固定，重啟不變，不能將此指標當成 API 效能或真實服務商撤銷成效。

資料庫及 journal/WAL 等相關檔案已排除 git；備份可停止全部 worker 後複製資料庫，
或使用 SQLite backup API。仍未提供備份排程、資料保留政策、schema migration 或防竄改稽核。
功能開關仍使用 `flags.json`，不在本次 SQLite 持久化範圍，多 worker 同時修改旗標的協調仍有限制。
測試使用各自的暫存資料庫，不會更動示範檔案。

## 團隊與目標（Task 1）

LeakGuard 掃描團隊 GitHub repo 中外洩的 API 金鑰或 token，通知 repo 負責人，並協助撤銷與輪替，以縮短外洩到處理的時間。

本次以功能開關驗證兩項功能：

- `one_click_revoke`：一鍵撤銷並產生輪替清單
- `severity_notify`：依嚴重度分級通知

| 成員 | GitHub 帳號 | 角色 | 任務／負責部分 | 期限 |
|---|---|---|---|---|
| A | `hambur0427` | PM | 任務 1：名單、目標、責任表、GitHub Project、時程 | 11/18 |
| B | `yu1234552026` | 開發者 | 任務 2：驗證與授權、SCA（Dependabot）、機密管理 | 11/21 |
| C | `a0987312820-web` | QA（兼設計） | 任務 3：假設、功能開關、ON/OFF 畫面、測試 | 11/22 |

B、C 已在受邀協作者中隨機分配帳號並指派任務 issue。個人報告 issue：B #11、C #12。完整分工、交接點與時程見 [`01_PM_任務1/分工表.md`](01_PM_任務1/分工表.md)。

## 協作規則（Assignment 11）

`main` 受 ruleset 保護：**所有變更都要經 PR**，需要 **1 個核准**，且 CI 的 `test` 通過才能合併。

1. **開 issue**：每項工作一個 issue，寫清楚負責人、完成條件、期限。
2. **開分支**：從最新的 `main` 開，命名 `類型/簡短說明`，例如 `docs/collaboration-rules`、`fix/rollout-validation`。
3. **開 PR**：照 `.github/pull_request_template.md` 填寫（做了什麼與原因、`Closes #issue`、怎麼測試、風險區域），並指定一位隊友審閱。
4. **審閱**：留具體意見，標明 `Blocking`／`Suggestion`／`Question`／`nit`，最後核准或要求修改。**回應時間：一個工作天內。**
5. **回應與修正**：逐則回覆審閱意見、推送修正；有核准且 CI 綠燈才合併。作者不自己核准自己的 PR。核准後若又推送新的 commit，舊核准會失效（ruleset 設定 dismiss stale reviews），須重新取得核准才能合併。
6. **機密不進 PR**：不要在 PR、issue、留言或 commit 放任何金鑰或 token。

本週審閱分工：B 審 A、C 審 B、A 審 C。負責資料夾見 `.github/CODEOWNERS`。
