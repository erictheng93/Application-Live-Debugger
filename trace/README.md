# Phase 2 Web fixture 與內建探針

此 fixture 使用 Axum 0.8.9、Hyper 1.12.0、Tokio 1.54.1、SQLx 0.9.0 與 PostgreSQL 16。HTTP handler 為每次請求配置唯一 context，透過應用程式 adapter 傳給另一個 Tokio runtime 上的資料庫工作。Future 包裝器於建立、每次 poll、完成與取消時記錄經過時間。無 context 的事件保留空值。同一 HTTP/2 連線上的請求可各自驗證。此語意需要應用程式埋點。

## 在自己的 PostgreSQL 測試實例重跑

設定 `DATABASE_URL` 指向可執行 `SELECT pg_sleep(...)` 的測試資料庫。服務預設使用隨機 loopback port。下列測試產生一次性 TLS 憑證、驗證每個請求的 HTTP 回執與 span，並將結果寫至指定的新檔案。需要 OpenSSL、uv 及專案指定的 Rust 工具鏈。

```sh
cargo build --locked --manifest-path trace/Cargo.toml
mkdir -p target/phase2
uv run --script trace/tests/workload.py trace/target/debug/ald-trace target/phase2/run.jsonl
```

Trace 檔使用封閉欄位集合，含 request/span ID、事件種類、耗時、狀態碼與 SQL 指紋。上限為 32 MiB，寫入隊列滿時記入 `/drops`。Dashboard 使用已完成、經管理員核對識別與雜湊的封存。控制面接受上限 16 MiB 的單份封存。管理員負責依保存期限清理來源檔。[控制面設定](../control-plane/README.md)

## 在既有 agent 啟用內建探針

執行 `ald probes` 可列出五個探針、marker 符號與相容版本。管理員應核對實際建置採用本版 marker ABI。在既有核准政策的 application 加上 `"adapter_version": 1`，並授權所需 marker 的 `measurement` 入口欄位。Agent 核對核准執行檔的 Build ID、SHA-256、符號位址及目標身分；另逐位元組比對該 ELF 的 `.ald.adapter` 區段與支援的 marker 格式，格式不符會回覆 `version_mismatch`。

```sh
ald register orders
ald builtin orders http
ald status SESSION_ID
ald cancel SESSION_ID
```

| 探針 | Marker | 擷取結果 |
| --- | --- | --- |
| http | ald_http_v1 | 請求耗時與狀態碼；session 另含取樣所得狀態碼次數 |
| sql | ald_sql_v1 | 查詢耗時；依已執行的預備陳述式回報 `pg_sleep_length_v1` 或 `pg_sleep_octet_length_v1` |
| sync | ald_sync_v1 | 同步工作耗時 |
| future | ald_future_v1 | 建立、poll、ready、取消及自建立起算的耗時 |
| future_terminal | ald_future_terminal_v1 | 僅擷取 ready 或取消，供單次終止事件取樣 |

每個 marker 僅提供一個 u64，由核心沿用既有預編譯 Aya 入口探針擷取。Agent 解碼 request ID、耗時與狀態，量測欄達編碼上限時標記 `possibly_saturated`。取樣、TTL、事件與程序配額、緊急停用及卸載由同一 agent 強制執行。測試 fixture 的聚合與請求追蹤使用合成 context ID，HTTP/SQL 欄位均由應用程式提供。

Marker 的高 32 位元為目標程序配置的 request ID，低 32 位元為量測值。0 表示 unknown。應用須在同一程序生命週期內配置唯一的非零 ID，跨 session 延續同一計數器。Fixture 從 1 配置至 4,294,967,295，耗盡後回覆 HTTP 503。程序重新啟動後，封存與查詢應依 application、boot ID、PID、程序開始時間及 build 身分分開。已封存的舊格式仍可重播。宣告舊版 24 位元 request 與測試標籤的 ELF 會回覆 `version_mismatch`。無效 marker 值只計入該筆 `not_captured.invalid_marker`，後續事件繼續擷取。

`tests/phase2/web-run.sh` 以 TLS／HTTP/2 執行偵錯器功能稽核。只有啟用驗收批次功能且要求證據的請求，才會在回執附上每次 marker 呼叫前後的 Linux `CLOCK_MONOTONIC` 時間、執行該次同步呼叫的 Linux TID 與耗時。各請求的 marker 可同時執行；回執收集器在 marker 返回後才記錄該請求的資料。內建探針在成功擷取時以 `execution.thread_id` 附上核心觀測到的 Linux 執行緒。Dashboard 在單筆事件詳細資訊中顯示「執行緒」。請求歸屬由應用的 request_id 決定。比對器以該次 marker 呼叫的 TID、eBPF 事件時間與解碼耗時尋找唯一對應的回執，再檢查 request ID、狀態碼、指紋及 Future 階段。候選不唯一會使驗證失敗。

執行 `python3 tests/phase2/web_truth.py SERIAL_LOG OUTPUT_DIR` 可重播比對並從 agent 事件匯出 Dashboard 封存。每個驗收 session 中，一個已知 request 只會有一個對應該探針的 span。匯出的 span ID 由 session ID 和該 request 的第一個事件序位組成；unknown 事件各自獨立。客戶端回執另存於原始觀測檔。上方 workload.py 只驗證應用 fixture。
