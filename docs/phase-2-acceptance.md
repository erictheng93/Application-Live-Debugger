# Phase 2 稽核紀錄

2026-12-01。Phase 2 功能驗證與相依授權掃描已在 CI 通過（提交 `0116a27`），正式發布仍受 NFR-03 效能門檻阻擋。[最新 ABI 驗證與待驗項目](#6-複核後的決策與待驗項目) · [前次功能驗收證據](#5-修復後複驗2026-12-01)

第 1–5 節保留當時的歷史結果，其中關於授權拒絕與授權門檻的敘述已由第 6 節的決議取代。依 PRD §9，發布門檻仍開啟。現有環境為 Apple Silicon macOS、Docker 與 QEMU TCG 的 x86-64 Linux 6.6.142 客體，正式 NFR-03 需要專屬 Linux 6.6 x86-64 runner。專案負責人決定保留既有相依授權清單，將掃描結果列入稽核。

## 1. 功能與證據

| 需求 | 本次驗證 | 重跑入口／證據 |
| --- | --- | --- |
| FR-201、202 | 依精確 build 的 DWARF 取得成員、指標與容器 layout。O0–O3 各驗證 400 筆，涵蓋成員、String、&str、有限整數 Vec、遮罩、截斷及拒絕未授權相鄰欄位。位址溢位、NULL、指標循環另由共用 wire 規則測試。 | [真值測試](../tests/members/run.sh) · [Linux 紀錄](../tests/phase2/evidence/members.serial.log.gz) · [wire 負向案例](../probe/common/tests/wire_inputs.rs) |
| FR-203 | 四個 build 綁定 marker 共用預編譯 Aya 探針。驗證未授權版本、成功啟用後的資料解碼與取消；另在真實 Web ELF 觀測到正確 HTTP status 與 request ID。 | [登錄表與前置條件](../trace/README.md) · [四種探針](../tests/phase2/evidence/builtins.serial.log.gz) · [Web 核心測試](../tests/phase2/evidence/web-preflight.serial.log.gz) |
| FR-204、205 | Axum/Tokio/SQLx fixture 在另一個 runtime 執行資料庫工作，涵蓋 Future 建立、poll、ready、取消及無 context。原測試只比對應用封存與回執。1,000 個請求、4,000 個 span、99.79% 關聯率及狀態分佈均不能作為偵錯器驗收數字。錯配與遺失欄為常數，77 個 unknown 由 fixture 指定。原 SQL 指紋為常數，canary 未檢查 agent 輸出。 | [Web 測試](../trace/tests/workload.py) · [結果與雜湊](../tests/phase2/evidence/http.json) |
| FR-206、209 | 無特權 Axum 控制面、版本化 OpenAPI、SQLite、簽章 JWT、角色及 application 權限、session 所有權、SSE 重連、gap、背壓、保存到期、撤銷及選用 OTLP。 | [設定及重跑方式](../control-plane/README.md) · [API 測試](../control-plane/test_api.py) |
| FR-207 | Chromium 跑過選行、可用性、擷取、取消、斷線與 TTL；在上述應用端封存中選取 request 1，得到 HTTP 200 與 132,743 µs 的 SQL span。瀏覽器測試使用實際 HTTP 服務與確定性 Unix socket fixture。另在 Linux 6.6 客體透過 HTTP、真實 agent 及 eBPF 核對原始碼第 15 行，SSE 擷取真值 391，零 drop，確認卸載。 | [瀏覽器紀錄](../tests/phase2/evidence/browser.log.gz) · [真實控制面紀錄](../tests/phase2/evidence/control-live.serial.log.gz) |
| FR-208 | 管理員上傳 ELF；驗證 SHA-256、Build ID、大小、解析資源與來源摘要。Linux 使用沙盒解析器，畸形 ELF、錯誤摘要及錯誤 Build ID 遭拒。 | [Linux 上傳測試](../tests/phase2/evidence/registry-linux.log.gz) · [完整流程](../tests/phase2/control_live.sh) |

## 2. 支援範圍

執行階段的字串上限 256 bytes，集合上限 16 個元素。解碼器支援 16、32、64 位元整數；客體測試只量到 Vec<i32>。category 欄位的 400 筆都是同一個常數。受核准 Rust reference／Box 依欄位及 build 驗證。Option、Result、浮點值與未驗證 layout 回覆明確狀態。既有 C 字串需逐欄授權公開字面值。

Web adapter 需要應用程式埋點。身分提供者發行 RS256 JWT，管理員設定可信 issuer、audience、公鑰、actor 與 application。Dashboard 使用原生 HTML/CSS/JavaScript，只經由版本化 API 操作。已脫敏的擷取透過 SSE 即時顯示；Request Timeline 查詢由管理員綁定至目標 build、程序與開始時間的已封存 trace。外部封存須由管理程序依保留政策清理。

## 3. 相依與授權稽核

RustSec 對四份鎖檔回報 0 筆已知漏洞。控制面已更新至 rusqlite 0.41.1 與 libsqlite3-sys 0.39.1。Dashboard 的瀏覽器測試相依經 npm audit 檢查，回報 0 筆漏洞。[開發相依 SBOM](../tests/phase2/evidence/dashboard-dev.cdx.json.gz)

原有 cargo-deny 清單維持有效，trace 有 5 筆、control-plane 有 4 筆授權拒絕。以下按套件去重。[掃描摘要](../tests/phase2/evidence/supply-chain.json) · [控制面 SBOM](../tests/phase2/evidence/ald-control-plane.cdx.json.gz) · [Web fixture SBOM](../tests/phase2/evidence/ald-trace.cdx.json.gz)

| 套件 | 未列入清單的授權 | 影響範圍 |
| --- | --- | --- |
| matchit 0.8.4 | BSD-3-Clause | trace、control-plane |
| subtle 2.6.1 | BSD-3-Clause | trace |
| ring 0.17.14、untrusted 0.9.0 | ISC | trace、control-plane |
| rustls-webpki 0.103.17 | ISC | trace |
| simple_asn1 0.6.4 | ISC | control-plane |

## 4. 效能與發布判定

本機預測試在相同客體內啟動 Axum、PostgreSQL 16 與 Aya agent。無探針下的 2,000 個請求耗時 7.566 秒，約 264 requests/s。正式門檻要求每個 29 秒視窗送出 29,000 個請求，單一 session TTL 30 秒，取樣率 0.25%，五組配對。專屬主機可使用 `tests/phase2/web-run.sh benchmark`；本機 `tests/phase2/web-run.sh measure` 按相同時間視窗記錄實際吞吐量，未達流量時回傳失敗。[預測試原始紀錄](../tests/phase2/evidence/web-preflight.serial.log.gz)

本機已跑完五組 HTTP 配對。無探針吞吐量為 96–225 requests/s，掛載後為 102–331 requests/s。五個 session 都覆蓋完整視窗，各擷取 6、7、9、6、18 筆，零 drop；結束後確認核心物件回收。五組均未達指定流量；最差 P95 +59.86%（門檻 ≤5%）、P99 +48.82%（≤10%）、每次命中額外 CPU 時間 +1,964.62 µs（<5 µs）也都超標，腳本依門檻回傳 exit 1。QEMU 使用軟體模擬，部分量測與其他客體測試共用主機。下表列出該次觀測的相對變化。[五組配對、逐筆延遲及判定紀錄](../tests/phase2/evidence/http-benchmark.serial.log.gz)

| 指標 | 五組中位數 | 最差一組 |
| --- | --- | --- |
| CPU 使用量相對變化 | +0.70% | +2.80% |
| P95 latency 相對變化 | +3.44% | +59.86% |
| P99 latency 相對變化 | −17.50% | +48.82% |
| 額外 CPU 時間／命中 | +340.64 µs | +1,964.62 µs |

本機另重跑 Phase 1 的 Linux 單元測試、目標身分、parser 沙盒、O0–O3 fixture 矩陣、位置解析、CLI/MCP session、CPU 保護、控制操作、link/PID 隔離及壓力測試。上述客體各自回報 exit 0。壓力測試的插樁區間約 9,931 hits/s；另行強制 ring 壓力時記錄 45 筆 drop 並成功回收核心物件。[本機回歸紀錄](../tests/phase2/evidence/phase1-regression.log.gz)

發布前需在同一份乾淨提交上完成 Phase 1 回歸與正式專屬硬體的 Phase 1/2 配對量測，並就上述授權拒絕完成稽核。這組歷史日誌含四種 agent 雜湊，http.json 的執行檔雜湊未能與建置核對，且未保留原始 trace。這些檔案無法證明同一份提交通過驗收。P1 的通用框架適配、其他 Rust 型別與 profiling 探針保留至後續階段。[Phase 1 驗收](phase-1-acceptance.md) · [Phase 2 CI](../.github/workflows/phase-two.yml)

## 5. 修復後複驗（2026-12-01）

程式與測試使用本機分支 `audit/phase2-repair` 的乾淨提交 `8e554325a0bf2d05b474681d687bd0a837f02a66`。上方第 1–4 節為舊結果。複驗的每份 Linux 日誌都記錄了提交、工作樹狀態及實際載入的程式雜湊。五個 Phase 2 客體套件使用相同的 agent SHA-256 `23fa1ebddcc7788d3bb99ab1cae09f8cccd9c16f5a3f6661393f050b08293299`。Phase 1 部分套件使用保留除錯資訊的同一次建置；將該執行檔移除除錯資訊後已逐位元組核對雜湊。[檔案索引及 SHA-256](../tests/phase2/evidence/rerun/manifest.json)

| 稽核項目 | 修正與實測 |
| --- | --- |
| FR-203–205 並行與身分 | 以真實 Axum、SQLx、PostgreSQL、Aya 與 CLI，在 Linux 6.6.142 客體進行十批 TLS／HTTP/2 測試。每批在同一連線多工 100 個請求，handler barrier 確認 100 個請求同時在途。每批每個探針各有最多 100 筆的 session。以批內唯一的 workload tag 找到客戶端回執，再獨立比對 agent 的 context、HTTP 狀態及 SQL 類型。 |
| 觀測分母 | 1,000 個 HTTP、1,000 個同步、1,000 個 Future 終止及 990 個 SQL 完成事件，共 3,990 筆。10 個取消請求未執行 SQL。3,950 筆有正確 context，40 筆明示 unknown，關聯率 98.9975%。錯配、缺筆、重複、核心 drop 均為 0。HTTP 為 980 個 200、10 個 408、10 個 500。另以兩個請求檢查 Future 的 start、poll、ready／cancel，獨立於上列分母。[量測結果](../tests/phase2/evidence/rerun/kernel-truth.json) |
| SQL、延遲與隱私 | 從實際執行的兩種預備陳述式取得指紋，agent 觀測到 500 與 490 筆。測試對慢 SQL 檢查 75 ms 下限、對慢同步路徑檢查 8 ms 下限。時間由應用 marker 量測；此測試未校準計時誤差上限。CLI 輸出、agent 輸出與稽核檔均納入 canary 搜尋。交換兩筆 context、將 SQL 指紋改成常數、刪除事件及插入 canary 的重播都遭拒。[真值與完整 agent 快照](../tests/phase2/evidence/rerun/agent-observations.jsonl.gz) · [負向重播](../tests/phase2/evidence/rerun/negative-replay.log.gz) |
| ABI 與過載 | 除已核准 ELF 雜湊、Build ID 與 DWARF 外，agent 比對 ELF 的 marker ABI 區段。無效 measurement 只計入該事件的 invalid_marker，下一筆合法事件仍可擷取。16 KiB ring 的早期壓測曾量到 79 筆 kernel drop；內建探針 ring 已增加至 32 KiB，保留每個 session 100 筆上限。[探針測試](../tests/phase2/evidence/rerun/builtins.log.gz) |
| Dashboard | Timeline 封存由 agent 實際輸出匯出。其 span ID 由 session ID 與批內 tag 組成，客戶端 span ID 只保留在回執。Chromium 用同一次測試的回執找到 request 49 的 HTTP 200 與 444,644 µs SQL。保留到期顯示明確狀態，HTTP 400／429 停止重連。[瀏覽器與 API](../tests/phase2/evidence/rerun/browser.log.gz) · [瀏覽器錯誤路徑](../tests/phase2/evidence/rerun/dashboard.log.gz) |
| 控制面 | 稽核先依權限篩選再分頁；唯讀 resolve 有獨立併行額度；viewer 回應隱藏 PC。已驗證靜態 CSP、撤銷後拒絕及中斷串流、socket 寫入逾時、JWT 演算法拒絕、授權範圍、分頁、OpenAPI 成功與錯誤回應。隱私測試將私密字串與公開對照值送進正式脫敏函式，核對 REST、SSE、SQLite、稽核、日誌及 OTLP。Linux 驗證 ELF 上傳的成功與拒絕。[Linux API 與 registry](../tests/phase2/evidence/rerun/registry.log.gz) · [HTTP → Aya → SSE](../tests/phase2/evidence/rerun/control_live.log.gz) |
| 供應鏈 | Phase 1 CI 掃 runtime、probe；Phase 2 CI 掃 trace、control-plane。三份受影響的鎖檔已將撤架的 sha2 0.11.2 更新至 0.11.3。原授權清單維持有效，Phase 1 掃描通過；Phase 2 的五筆與四筆授權拒絕仍會使 Phase 2 job 失敗。[Phase 1 掃描](../tests/phase2/evidence/rerun/phase-one-supply.json) · [Phase 2 掃描](../tests/phase2/evidence/rerun/phase-two-supply.json) |

重播指令如下。第一個參數可直接使用壓縮的客體原始日誌，會重新比對每筆 agent 事件和客戶端回執，產生 timeline 與摘要。

```sh
python3 tests/phase2/web_truth.py tests/phase2/evidence/rerun/web_live.log.gz target/phase2/replay
```

本次 NFR-03 本機診斷共五組，每組完整 29 秒。基線為 422–427 requests/s，掛載後為 411–416 requests/s，均未達 1,000 requests/s。每組實際擷取 38、30、22、30、24 筆，零 drop，卸載後確認核心物件回收。

| 指標 | 中位數 | 最差一組 | 門檻 |
| --- | ---: | ---: | ---: |
| CPU 相對增幅 | +1.16% | +1.80% | ≤5% |
| P95 latency 相對增幅 | +4.48% | +5.82% | ≤5% |
| P99 latency 相對增幅 | +10.45% | +17.09% | ≤10% |
| 額外 CPU 時間／命中 | +57.25 µs | +73.34 µs | <5 µs |

QEMU 的流量、P95、P99 與每次命中成本未達標，腳本回傳 1。正式量測仍須專屬 Linux 6.6 x86-64 主機；授權拒絕與正式效能門檻列為發布阻擋項。[五組配對與原始延遲](../tests/phase2/evidence/rerun/measure.log.gz)

Phase 1 功能回歸含 Rust 單元測試、parser 與目標身分、最佳化矩陣、位置與成員擷取、存取控制、CLI／MCP、link 與 ring 壓力。第一次 session 測試與其他 QEMU 客體並跑時超過 32 秒。相同提交單獨重跑通過，30 秒 TTL 的卸載確認耗時 0.585 秒；兩次日誌都已保存。Rust 四個 workspace 的 fmt、clippy、測試與 Dashboard 的 npm audit 亦通過。[並跑失敗紀錄](../tests/phase2/evidence/rerun/session-parallel.log.gz) · [單獨重跑紀錄](../tests/phase2/evidence/rerun/session.log.gz)

## 6. 複核後的決策與待驗項目

- **SQL 指紋的支援範圍**。Phase 2 僅核對 fixture 已知的兩種 PostgreSQL 預備陳述式。查詢代碼與指紋的對照寫在 adapter 和 agent；其他 SQL 形狀須先增加對照與測試。驗收數字對應這兩種查詢。
- **TTL 強制卸載**。多人共用 TCG 的 32 秒逾時仍列為待驗，單獨重跑的 0.585 秒只描述該次結果。取得專屬 Linux 6.6 x86-64 主機後，使用下列入口直接在主機執行，分別保留空載及代表性並行負載下的日誌。對照核准的 30 秒 TTL，確認到期後的命中遭排除、agent 回報卸載，並核對卸載延遲 ≤1 秒及 BPF 物件回收。此檢查與兩個 Phase 的 NFR-03 五組配對量測分開判定。

```sh
ALD_RUNNER_CLASS=dedicated ALD_RUNNER_MODE=direct tests/session-e2e.sh
```

**負向重播**。下列指令先驗證原始封存，再逐案複製並竄改輸入，核對拒絕原因及計數。CI 對每次新擷取的檔案執行相同的五項測試。舊的四行日誌保留為歷史紀錄。

```sh
python3 tests/phase2/negative_replay.py tests/phase2/evidence/rerun/agent-observations.jsonl.gz
```

**FR-304 審批預覽**（已決議，[PRD §9.2](../PRD.md)）。選用的 `POST /api/v1/approvals/{actor}` 保留於程式碼，僅在 application 設定 `approval_reviewer` 時生效，未設定時行為與 Phase 2 相同。Phase 2 功能通過不代表此路由或完整 FR-304 通過；高風險腳本審批與敏感名稱例外屬 Phase 3。專項測試、HTTP 契約及 agent socket 的授權邊界見[控制面審批說明](../control-plane/README.md#phase-3-fr-304-人工審批待獨立稽核)。

**NFR-03 判定規則**（已決議，[PRD §9.2](../PRD.md)）。規則於量測前鎖定：專屬主機的 count-only 每次命中 < 5 µs 時維持現行提議值；≥ 5 µs 時絕對上限改為同機 count-only 中位數的 1.5 倍，相對門檻不變。量測完成前 Phase 1 與 Phase 2 標示為「功能驗證通過、未發布」。

**相依授權**（已決議，[PRD §9.2](../PRD.md)）。允許清單加入 BSD-3-Clause 與 ISC，copyleft 授權維持排除。六個受影響套件為 Axum 路由的 `matchit`，Rustls 路徑的 `subtle`、`ring`、`untrusted`、`rustls-webpki`，以及 JWT 路徑的 `ring`、`untrusted`、`simple_asn1`。提交 `0116a27` 的 Phase 1 與 Phase 2 CI 均通過 `scripts/release/supply-chain.sh`，此門檻關閉。發布二進位檔時須隨附第三方授權聲明，列為發布檢查項目。

**Marker ABI**。v1 的高 32 位元全部用於 request ID，0 表示 unknown。fixture 在同一程序內最多配置 4,294,967,295 個 ID；耗盡後回覆 503。已封存的測試資料仍可重播。舊版已編譯 ELF 會因描述不符而被拒絕，須重建並重新核准。新測試在回執保存每次 marker 呼叫前後的單調時鐘及對應耗時，以原生 TID、agent 時戳與耗時選出唯一一個同步呼叫的回執，再核對 request ID。TID 只核對當次 marker 呼叫所屬執行緒；跨 worker 的 request 關聯仍取決於明示 context。無法唯一比對時驗證失敗。此時間紀錄只在 fixture 稽核模式啟用。

**本輪證據**。乾淨提交 `30534d6` 的 Linux 6.6.142 客體測得峰值 100 並行，1,000 個請求的 3,990 筆預期終止事件全數收到，3,950 筆正確關聯、40 筆 unknown；錯配、缺筆、重複、核心 drop 都為 0。Web、內建探針、核心及 session 客體套件均回傳 0。單獨執行的 30 秒 TTL 測得 0.643 秒卸載確認延遲；專屬硬體的並行負載複驗仍開放。Chromium 以本輪封存查到 request 53 的 HTTP 200 與 301,194 µs SQL。FR-304 的獨立 HTTP 測試通過，使用真實 JWT 與 SQLite、模擬 agent socket。四個 Rust workspace 的 fmt、clippy 及測試均通過。本輪沒有新增正式 NFR-03 量測。[證據與 SHA-256](../tests/phase2/evidence/abi-review/manifest.json) · [新版關聯摘要](../tests/phase2/evidence/abi-review/kernel-truth.json) · [五項負向測試結果](../tests/phase2/evidence/abi-review/negative.log)

重播新版 ABI 與並行擷取的原始紀錄：

```sh
python3 tests/phase2/web_truth.py tests/phase2/evidence/abi-review/web-live.log.gz target/phase2/review
python3 tests/phase2/negative_replay.py target/phase2/review/agent-observations.jsonl.gz
```

## 7. 事件的執行位置（FR-204）

內建探針以 `execution.thread_id` 回報該次命中的 Linux 執行緒。請求身分只取應用提供的 `request_id`。Dashboard 可在單筆擷取事件或 Timeline 事件展開「執行緒」，unknown 保留原狀。既有 SQLite session 快照在讀取時轉成新版結構；沒有執行緒資訊的舊封存不補值。

跨執行緒比例只使用 1,000 個主要請求的 agent 事件。分母為至少觀測到一筆非空 request ID 的不同請求數；分子為其中實際觀測到至少兩個不同 TID 的請求數。比對器先以 request ID 分組，再計算組內不同的執行緒；unknown 與另外兩個 Future 生命週期案例分開列示。

**實測結果：990／990（100%）**。在提交 `aaa1680` 的 Linux 6.6.142 客體上，十批各 100 個 TLS／HTTP/2 並行請求中，990 個有明示 request ID，每個都在至少兩條執行緒上留下 agent 事件。另 10 個請求共產生 40 筆 unknown 事件；它們的跨執行緒狀態無法從產品事件判定。以全部 1,000 個請求計，已證實跨執行緒的比例至少為 99%。3,990 筆預期終止事件全部收到，錯配、缺筆、重複及核心 drop 均為 0。Chromium 已核對展開的慢查詢事件與同次封存內的執行緒相符。[結果與分母](../tests/phase2/evidence/execution/kernel-truth.json) · [原始快照及客戶端回執](../tests/phase2/evidence/execution/agent-observations.jsonl.gz) · [驗證檔案與雜湊](../tests/phase2/evidence/execution/manifest.json)

```sh
python3 tests/phase2/web_truth.py tests/phase2/evidence/execution/web-live.log.gz target/phase2/execution-replay
```

## 7. FR-210 條件式觸發（2026-12-12）

功能驗證通過，正式效能待專屬主機量測。Linux 6.6.142 x86-64 客體通過 `probe/check-kernel.sh`、`tests/session-e2e.sh` 與 `tests/members/run.sh`。100% 取樣、額度 1 筆時，依序送入 101 次不符合與 1 次符合，結果為 `captured=1`、`condition_unmatched=101`、`dropped=0`。O0 至 O3 均驗證成員路徑。控制面拒絕附帶條件的解析、審批與掛載。

[PR #6](https://github.com/erictheng93/Application-Live-Debugger/pull/6) 列出測試對照。CI 的 `condition_never` 以五組無探針與條件永不成立的視窗配對，僅供參考。正式 NFR-03 仍須依 §9.2 在專屬 Linux 6.6 主機重測。
