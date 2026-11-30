# Phase 2 稽核紀錄

2026-11-30。Phase 2 尚不能驗收。以下為修正前工作樹的歷史結果。依 PRD §9，發布門檻仍開啟。現有環境為 Apple Silicon macOS、Docker 與 QEMU TCG 的 x86-64 Linux 6.6.142 客體，正式 NFR-03 需要專屬 Linux 6.6 x86-64 runner。專案負責人決定保留既有相依授權清單，將掃描結果列入稽核。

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
