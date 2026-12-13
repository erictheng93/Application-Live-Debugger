# Application Live Debugger

**目前狀態：Phase 1 與 Phase 2 的功能驗證已通過，發布門檻仍未通過。**
NFR-03 效能仍待專屬 Linux 主機量測，量測完成前不視為已發布。目前建議只在測試環境使用。[Phase 1 驗收紀錄](docs/phase-1-acceptance.md) · [Phase 2 驗收紀錄](docs/phase-2-acceptance.md) · [發布門檻（PRD §9）](PRD.md) · [NFR-03 專屬主機量測步驟](docs/nfr-03-dedicated-host.md)

Application Live Debugger 讓開發與維運人員不用重啟或修改程式碼，就能讀取執行中的 Rust 程式在指定原始碼行的變數值。每次擷取都必須事先核准目標與欄位，並設有時限、留下稽核紀錄。

## 支援範圍與限制

- 目標程式須為 little-endian x86-64 ELF。完整 DWARF 可內嵌，或由管理員[指定同一建置的獨立符號檔](docs/operations.md#分離式-dwarf-fr-113)。驗收基線為 Linux 6.6 LTS。探針的核心版本檢查接受 6.6 系列的 6.6.35 起，或 Linux 6.10 以上，另須通過 BTF 配置檢查。[探針執行條件](probe/README.md)
- 每個 session 最多擷取 100 筆事件、最長 30 秒，先達到任一上限即停止。
- 五個內建探針（`http`、`sql`、`sync`、`future`、`future_terminal`）都需要應用程式事先埋入對應的 marker。
- 支援 8、16、32、64 位元的有號與無號整數、布林、C 字串、Rust `String`／`&str`，以及元素寬度為 16、32 或 64 位元的整數 `Vec`（最多 16 個元素）。字串須經逐欄位授權才會顯示內容。

## 系統架構

```mermaid
flowchart TB
    cli["ald CLI"] <-->|Unix socket| agent
    mcp["ald-mcp（MCP 用戶端透過 stdio 連入）"] <-->|Unix socket| agent
    subgraph web["Phase 2 開發版 · Web 介面"]
        dashboard["Dashboard"] <-->|HTTP 診斷請求與 SSE 事件串流| api["ald-control-plane"]
        api --> db[("SQLite · 快照與稽核紀錄")]
    end
    api <-->|Unix socket| agent
    subgraph runtime["Phase 1 · 單機 Linux 擷取服務"]
        agent["ald-agent · 驗證政策與目標身分，管理 session"]
        agent <-->|解析欄位與探針位置| dwarf["與目標建置相符的 ELF / DWARF"]
        agent -->|透過 Aya 掛載| probe["核心 eBPF uprobe"]
        target["執行中的目標程序"] -->|執行至探針位置| probe
        probe -->|透過 ring buffer 傳回事件| agent
    end
```

以查詢一個變數為例，CLI 和 MCP 直接向本機 agent 提出請求；Dashboard 則先由控制平面核對使用者身分與應用權限。探針命中後，agent 解碼事件並依政策遮罩敏感值，再將快照提供給呼叫端。擷取期限屆滿、事件額度用盡或使用者取消時，agent 會卸載探針。

## Phase 2 開發版

CLI 與 MCP 的解析、擷取請求可加入 `"condition":{"op":">=","value":42}`，只比較本次核准的整數或布林欄位。適用於函式入口及原始碼行，包含成員路徑。[FR-210 操作與計數](docs/operations.md#fr-210-條件式觸發)

Phase 2 增加巢狀欄位擷取、Web 診斷探針、HTTP API 與 Dashboard。開啟 Dashboard 前先依控制面說明註冊身分、受核准程序、符號與來源。功能驗收、效能量測條件與發布狀態收錄於[Phase 2 稽核紀錄](docs/phase-2-acceptance.md)。[控制面與 Dashboard](control-plane/README.md) · [Web fixture 與內建探針](trace/README.md)

## 取得快照

先由管理員依[操作手冊](docs/operations.md)啟動 agent 並核准欄位，再以政策指定的 `actor_uid` 操作。以下以測試應用 `fixture` 為例。將核准的欄位存為 `request.json`，例如在 `observe_order` 的入口讀取巢狀成員 `order.customer.id`：

```json
{
  "application_id": "fixture",
  "function": "observe_order",
  "variable": "order.customer.id",
  "location": {"kind": "function_entry"}
}
```

```sh
ald register fixture
ald resolve < request.json
ald inspect < request.json
ald status SESSION_ID
ald cancel SESSION_ID
```

用 `inspect` 回傳的 `session_id` 取代 `SESSION_ID`。用 `status` 查詢快照，或用 `cancel` 提前停止擷取。

Phase 2 可用 `ald probes` 查看內建探針及其 marker。以已埋點並核准 HTTP 探針的 `orders` 應用為例，啟動後同樣用 session ID 查詢結果。[Web fixture 與探針授權設定](trace/README.md)

```sh
ald probes
ald register orders
ald builtin orders http
ald status SESSION_ID
```

以下節錄自測試應用 `fixture` 的內建 HTTP 探針驗收。這次 `ald status` 顯示探針擷取滿 100 筆後已卸載，過程中沒有遺失事件。[原始快照](tests/phase2/evidence/execution/agent-observations.jsonl.gz)

```json
{
  "session_id": 2356653968175888,
  "status": "completed",
  "reason": "event_budget",
  "captured": 100,
  "dropped": 0,
  "probe_detached": true
}
```

MCP 用戶端透過 stdio 啟動 `ald-mcp`，可先用 `list_approved_fields` 列出對端 UID 獲准查詢的欄位，再用 `resolve_variable` 確認已註冊目標的欄位能否解析。這兩項唯讀操作分別對應 `ald fields` 與 `ald resolve`。需要擷取時用 `inspect_variable` 建立 session，以 `session_status` 查詢或 `cancel_session` 取消。CLI 與 MCP 預設連線至 `/run/ald/agent.sock`，測試可設 `ALD_SOCKET`。

取樣率、狀態與錯誤碼、敏感欄位與字串授權、稽核檔配額及緊急停用方式見[診斷服務操作手冊](docs/operations.md)。

## 在本機驗證

安裝 Docker、專案指定的 Rust 工具鏈、對應平台的 bpf-linker 0.13.0，然後執行下列指令。最後一項會啟動隔離的 x86-64 Linux 6.6 客體，在真實核心執行預編譯探針。

```sh
rustup target add x86_64-unknown-linux-musl
rustup component add llvm-tools-preview
rustup toolchain install nightly-2026-09-28 --component rust-src --target x86_64-unknown-linux-musl
cargo test --locked
tests/session-e2e.sh
```

編譯與最佳化矩陣可用 `tests/acceptance/build-matrix.sh live` 重跑。用 `probe/check-kernel.sh` 測試 kernel event budget、ring 滿載與清理。用 `tests/acceptance/run-benchmark.sh` 執行配對基準測試。OrbStack 的 Docker context 可以直接承載上述測試。[Linux 測試環境](tests/runner/README.md)

## 專案授權

本儲存庫目前未提供專案本身的 `LICENSE` 檔。
