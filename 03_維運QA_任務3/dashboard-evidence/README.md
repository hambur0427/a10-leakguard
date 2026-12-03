# C 的 admin 儀表頁與 ON/OFF 展示對照（issue #24）

負責人：C 王妘瑄（QA 兼設計）｜2026-12-03 個人驗證｜期限 12/08。
本次為個人驗證，不將個人操作冒稱為全員彩排。

## 實際畫面

| 畫面 | 實際結果 |
|---|---|
| [空樣本、兩旗標 ON](01-empty-on.png) | 0 次、尚無樣本，兩總開關與對 alice 生效皆 ON |
| [成功撤銷後，仍為 ON](02-revoked-on.png) | 1 次、45.75 秒；數值來自此次實際操作，不是效能基準 |
| [bob 的 ON 畫面](03-bob-on.png) | 剩餘 open 告警有撤銷按鈕，通知依嚴重度分級 |
| [同樣本、兩旗標 OFF](04-revoked-off.png) | 仍為 1 次、45.75 秒，兩開關與生效狀態改 OFF |
| [bob 的 OFF 畫面](05-bob-off.png) | 無撤銷按鈕，改為手動處理；通知全部即時 |
| [bob 直接讀儀表頁](06-bob-forbidden.png) | HTTP 403，無指標資料洩漏 |

![ON 時的管理員儀表頁](02-revoked-on.png)
![OFF 時的管理員儀表頁](04-revoked-off.png)

## 本機測試

- main `777de14`：原有 65 個案例全部通過（2.61s）。
- C 儀表頁分支：75 passed in 2.66s（保留原 65 個，新增 10 個）。
- B 原始 `76ffce0`：71 passed in 4.00s。
- C 改動與 B `76ffce0` 的隔離組合驗證：81 passed in 4.72s。
- `git diff --check` 通過。實際 CI 結果另見 PR。

新增案例包括空樣本、撤銷後中位數與 JSON 一致、重複／拒絕不重計、兩旗標 ON/OFF、ON 但 rollout=0 的生效差異、三種非 admin 的 403、匿名 401，以及 B 的 list_revoked 介面每次重新讀取。

## 啟動與重播

1. 在隔離的展示資料與 flags.json 副本上啟動，勿覆蓋需要保留的資料。預設 Flask port 5000 不可用時可執行 `flask --app app:create_app run --port 5064`，不需要修改 app.py。
2. 先確認兩旗標 `enabled=true`、`rollout=100`。登入 `/login/alice`，開 `/admin/dashboard`，空樣本為 **0 次／尚無樣本**，兩開關 ON。
3. 進 `/alerts` 按一次「一鍵撤銷並產生輪替清單」，再回儀表頁，應為 **1 次**與該成功撤銷的耗時（秒）。開 `/admin/metrics` 核對相同數值。
4. 管理員以有效 CSRF token 對 `/admin/flags/one_click_revoke`、`/admin/flags/severity_notify` POST `{"enabled":false}`；或只對隔離展示副本使用 flags.set_flag。重新整理儀表頁，兩列的總開關與生效狀態皆 OFF，撤銷指標保留。
5. 登入 bob 開 `/alerts`：沒有撤銷按鈕、通知回到全部即時。用有效 CSRF 直接撤銷仍回 404；無效 CSRF 回 403。可沿用 A 的 PR #21 步驟 2–8，把管理員 JSON 檢視改為 `/admin/dashboard`。
6. bob、chen、dana 各以獨立 session 存取 `/admin/dashboard` 均回 403；匿名回 401。不要用同一瀏覽器的普通分頁冒充獨立帳號 session。

ON/OFF 截圖是同一次實際操作前後的畫面；耗時取決於告警建立後過了多久，不是效能測量，不與不同啟動時間比較效率。

## 資料存取與合併

儀表頁優先讀 `app.store.list_revoked()`（B 在 #22 公布的契約），每次 GET 重新查詢，不修改查詢結果、不快取在 worker 中。B 尚未合併時讀取現有 `app.alerts`；頁面會明確標示資料來源與限制。SQLite 多 worker 仍需相同資料庫路徑與固定 SECRET_KEY。

`app.py` 僅增加模組 import 與路由註冊；模板、查詢及測試放獨立檔案，減少與 B 的重疊。誰先合併就通知另一位 rebase，再跑完整測試；新 commit 後重新取得核准。

12/15 前的全員彩排需在整合後依《期末展示腳本.md》實際計時，仍待全員安排。
