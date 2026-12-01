# 單機 HTTP 控制平面

`ald-control-plane` 以專用一般 Unix 帳號執行。Agent 政策的 `actor_uid` 必須是此帳號，並限定能操作的 PID、build 與欄位。服務只監聽 loopback，遠端部署使用 TLS 反向代理。設定檔、OIDC 公鑰、來源檔、timeline 與 parser 執行檔須由主機管理者提供。SQLite 與符號目錄由服務帳號獨占，權限設為 0700。單台機器使用一個控制平面實例。

```sh
cargo build --release --locked --bin ald-artifact
cargo build --release --locked --manifest-path control-plane/Cargo.toml
ALD_SOCKET=/run/ald/agent.sock ALD_HTTP_LISTEN=127.0.0.1:8080 \
  control-plane/target/release/ald-control-plane /etc/ald/api.json
```

以下設定示意中的識別值、路徑和雜湊需換成該次註冊的實際值。OIDC 發行者須為 API audience 簽發 RS256 JWT，服務檢查簽章、issuer、audience、subject、exp、nbf（如有）。設定中的 actor 是 JWT subject；角色與應用權限由本機設定決定。金鑰輪替時更新管理者指定的 PEM 公鑰並重新啟動。

```json
{
  "issuer": "https://id.example.org",
  "audience": "ald-api",
  "public_key": "/etc/ald/idp-public.pem",
  "database": "/var/lib/ald-api/api.sqlite",
  "symbol_directory": "/var/lib/ald-api/symbols",
  "artifact_tool": "/usr/local/bin/ald-artifact",
  "dashboard": "/usr/share/ald/dashboard",
  "actors": {"operator-subject": {"role":"admin","applications":["orders"]}},
  "applications": {
    "orders": {
      "pid":1234, "start_time_ticks":456, "boot_id":"<boot uuid>",
      "build_id":"<hex build ID>", "sha256":"<64 lowercase hex>",
      "approver":"CHG-1234",
      "source_revision":"<revision>", "source":"/srv/ald/src/orders.rs", "source_sha256":"<64 lowercase hex>",
      "fields":[{"application_id":"orders","function":"observe","variable":"value","location":{"kind":"source_line","line":2}}]
    }
  }
}
```

以 admin 身份上傳已核准的含 DWARF 執行檔。API 確認 SHA-256，Linux 上再由既有的 seccomp parser 檢查 Build ID 與 debug section，成功後以 digest 為檔名持久化。每次上傳最多 64 MiB，同時只接受一個上傳。Source revision 與來源檔雜湊由該已核准 build 的設定提供。

```sh
curl --fail -H "Authorization: Bearer $TOKEN" --data-binary @orders \
  http://127.0.0.1:8080/api/v1/symbols/orders
curl --fail -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/api/v1/openapi.json
```

| 角色 | 權限 |
| --- | --- |
| viewer | 查詢允許的應用、來源、欄位可用性及 timeline |
| operator | 加上建立、查詢與取消本人的 session |
| admin | 加上符號註冊、授權範圍內的稽核查詢及撤銷。撤銷其他 actor 要求涵蓋該 actor 的所有應用 |

`DELETE /api/v1/actors/{subject}` 持久化撤銷並要求 agent 取消 session，回覆的 `detach_pending` 為尚待確認卸載的數量。API 的 audit 記錄 actor、target、核准者、擷取設定、用量、停止結果。Agent 的主機層稽核仍寫在原本的位置。Session 列表至多回傳本人最近 16 筆，已知 ID 可單獨查詢。SSE 序號從 1 開始，HTTP 重連帶 `Last-Event-ID`。Agent 的累計 drop 在結束時送出 gap，接著送出最終狀態。每位 actor 最多同時使用 4 條 SSE 連線，服務合計上限 32 條，每個 session 的 agent 輪詢與瀏覽器分開。狀態中的 `probe_detached` 表示 agent 是否已確認卸載。

`snapshot_seconds` 預設 86400，`audit_seconds` 預設 7776000，設定只能縮短保存期限。服務在啟動時與執行期間清理過期 SQLite 資料。若快照先於探針到期，會清除事件並保留撤銷所需的 session 所有權，待停止後刪除記錄。可選的 `otlp_collector` 填 loopback 位址（如 `127.0.0.1:4318`）會於 session 結束時送出 OTLP/HTTP JSON 至 `/v1/logs`。每筆只含數字 session ID 與已知的擷取狀態。隊列最多 32 批，滿載或收集器故障會捨棄匯出。預設停用。

要提供 Request Timeline，在該應用加入 `"timeline":{"path":"/srv/ald/traces/run.jsonl","sha256":"<64 lowercase hex>","started_at":<unix seconds>}`。管理者需確認這份封存輸出來自設定中的 PID、boot、start ticks 與 build，`started_at` 設為最早擷取時間。服務會驗證檔案 digest、每列欄位及已註冊目標，依快照保存期限拒絕過期檔案。檔案最多 16 MiB，必須有完整換行結尾。由產生 timeline 的管理程序在到期時刪除原始封存及備份。API 可用 `request_id`（數字或 `unknown`）、`offset`、`limit` 查詢，預設每頁 100 筆，上限 1000 筆。

```sh
cargo test --locked --manifest-path control-plane/Cargo.toml
cargo build --locked --manifest-path control-plane/Cargo.toml
python3 control-plane/test_api.py
# Linux：以非 root 身份加入真實 parser、已建置且含 DWARF 的 x86-64 ELF
ALD_TEST_ARTIFACT_TOOL="$PWD/target/release/ald-artifact" \
  ALD_TEST_ELF="$PWD/target/release/ald-fixture" python3 control-plane/test_api.py
```

HTTP 測試使用暫時 RSA 金鑰、SQLite 和模擬 agent socket；可選 Linux 模式實際上傳有效與畸形 ELF。透過 `ALD_E2E_TRACE` 指定封存輸出，追加 `node --test dashboard/integration.cjs` 可執行瀏覽器整合測試。

## 稽核查詢與 SSE

稽核查詢先依管理員的應用範圍及 actor、target、since、until 篩選，再依寫入順序由新到舊傳回。每筆有整數 `id`，`limit` 預設及上限均為 1000，最小為 1。下一頁帶 `before=<上一頁最後一筆 id>`，沿用原本的篩選條件；空陣列表示已讀完。撤銷後的已驗證 actor 嘗試存取也會計入每分鐘的拒絕摘要。

同時最多處理兩個唯讀 resolve；這類查詢獨立於撤銷與掛載用的鎖。viewer 的 resolve 回應只提供可用性、型別、變數及位置。連線連續 10 秒無法寫入 socket 時會中止並釋放 SSE 名額。HTTP 測試會將私密字串及已核准的公開字串送入正式 agent 字串脫敏函式，再透過測試 socket 傳送其輸出，核對 SSE、SQLite、稽核、服務日誌及 OTLP。此測試的輸入邊界是脫敏函式；核心擷取另由 Linux 測試覆蓋。


## Phase 3 FR-304 人工審批（待獨立稽核）

本分支保留 `POST /api/v1/approvals/{actor}` 作為 Phase 3 的動態 HTTP 診斷功能。Phase 2 功能驗收排除此路由。FR-304 的高風險腳本審批與敏感名稱例外仍待實作。部署此 HTTP 流程時，應將 agent socket 限於專用服務帳號。直接存取 CLI／MCP 仍依 agent 的本機政策授權。

| 步驟 | 可核對的行為 |
| --- | --- |
| 設定 | application 設定選填的 `approval_reviewer`。啟用後，該應用的每次 HTTP 動態掛載均須一份核准；未設定時沿用原掛載授權。啟動時檢查指定 reviewer 具有該應用的 admin 權限。`approver` 為設定檔內的核准來源標籤，實際審批人以 JWT subject 識別。 |
| 核准 | 指定 reviewer 用自己的 JWT 向 `POST /api/v1/approvals/{actor}` 提交與建立 session 相同的 Inspect JSON。`actor` 必須是另一個有該應用權限的 operator 或 admin。系統核對已登錄的符號、agent 目前的程序及 build 身分。成功回覆 `plan`、`sha256` 與 Unix 秒數 `expires_at`。 |
| 計畫綁定 | 計畫含協定版本、模式、雙方身分、操作角色、應用、PID、boot ID、程序起始 ticks、Build ID、執行檔 SHA-256、來源 revision 與摘要、欄位位置、擷取 TTL 和事件上限。省略 TTL 或事件上限時使用 15 秒及 100 筆。每個操作人與應用只留最新一份核准，有效期最多 60 秒，並受 reviewer 的 JWT 到期時間限制。 |
| 消耗 | 操作人用自己的 JWT 向 `POST /api/v1/sessions` 送出原計畫。控制面重算摘要，檢查效期與雙方撤銷狀態，以同一 SQLite 交易刪除核准並登錄 `consume_approval`。併行重送最多取得一次掛載；消耗後若 agent 拒絕掛載，重試須重新核准。服務重啟會清除待用核准。 |
| 稽核 | `approve` 紀錄含 reviewer、計畫、摘要及到期時間；`consume_approval` 與成功的 `attach` 紀錄可依計畫摘要串接。撤銷 reviewer 會阻止尚待用的核准。已建立的 session 按操作者的撤銷、取消及 TTL 規則終止。 |

從專案根目錄執行下列指令，可獨立複核此路由。測試啟動實際 HTTP 控制面、SQLite 與簽章 JWT，透過 Unix socket 上的測試 agent 核對掛載次數，涵蓋自我核准拒絕、效期、計畫摘要、取代、並行重送、稽核及撤銷。服務須以非 root 身分執行。預設測試預先登錄 fixture 的符號；Linux 的實際 ELF 上傳可沿用上方的環境設定。

```sh
cargo build --locked --manifest-path control-plane/Cargo.toml
python3 control-plane/test_api.py --approvals-only
```

[核准與掛載實作](src/main.rs) · [SQLite 核准交易](src/store.rs) · [HTTP 測試](test_api.py)
