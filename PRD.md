# Application Live Debugger
## 產品需求規格書（PRD）

**版本：** v1.0 · **日期：** 2026-11-29 · **狀態：** 基準規格草案，待開發團隊審核

**產品定位：** Rust-native、Aya-first、AI-native 的開源應用程式動態除錯基礎設施。

**產品使命：** 讓開發者與 AI Agent 安全地檢查、理解與診斷正在運行的應用程式，在支援範圍內不必暫停服務、修改業務程式碼或重新部署。

## 1. 產品概述

### 1.1 背景與問題

傳統 APM 提供 Logs、Metrics、Traces，卻通常無法回答「特定原始碼位置的變數現在是什麼？」。傳統 Debugger 又可能暫停程序，難以用於高併發 Production。Rust 原生執行檔、最佳化、非同步狀態機與多執行緒使診斷更具挑戰。本產品以 Linux eBPF Uprobe、DWARF 與受控 Capture Plan 建立非中斷式診斷能力，並提供人員及 AI 共用的操作介面。

### 1.2 目標與成功定義

| ID | 產品目標 | 成功定義 |
|---|---|---|
| G-01 | 核心自主 | 自行維護 DWARF 語意解析、Capture Plan、Aya 探針生命週期；不依賴 GhostScope。 |
| G-02 | 正確性優先 | 支援範圍內的擷取結果可由已知真值驗證；無法解析時明確失敗，不回傳猜測值。 |
| G-03 | 安全 Production 診斷 | 已授權目標、有限讀取、雙層 TTL、配額、脫敏與稽核；不暫停整個程序。 |
| G-04 | AI-native | MCP 與 CLI 使用相同診斷服務與政策；AI 不直接持有主機高權限。 |
| G-05 | Web-based | 第二階段提供原始碼、變數、請求關聯及探針管理的統一 Dashboard。 |
| G-06 | 可維護及擴充 | 清晰模組邊界、版本化契約、可重現建置、自動測試、公開相容性矩陣。 |

### 1.3 目標使用者及主要情境

| 角色 | 需求 |
|---|---|
| 開發者 | 以函式及變數名稱取得即時快照，排查間歇性錯誤。 |
| SRE / DevOps | 在不中斷服務下確認效能問題、控制探針與監測開銷。 |
| Security / 管理員 | 授權目標與欄位、限制擷取、稽核及緊急停用。 |
| AI Coding Agent | 查詢可用變數，提出受控擷取請求，使用已脫敏證據進行根因分析。 |

### 1.4 非目標

不取代 GDB/LLDB；不提供單步執行、暫停、修改目標記憶體或任意程式執行。不承諾零開銷、任意最佳化變數皆可取得、事後還原未擷取的歷史值，亦不承諾所有語言、OS 或雲端環境皆可支援。不自行打造完整 APM 或前端 Session Replay 平台。

## 2. 已確認決策與階段範圍

| 決策 | 規範 |
|---|---|
| 核心獨立 | 不 Fork、不整合、不引進 GhostScope（含執行檔、程式碼或 Runtime 依賴）；不直接依賴 BCC/libbpf。 |
| Rust / Aya | Rust 為核心語言；Aya 與 aya-ebpf 為必要 eBPF 框架。預編譯探針優先，第一、二階段不引入 Runtime Compiler。 |
| 基礎函式庫 | gimli、object、rustc-demangle、rmcp、Tokio、Serde、regex；均須鎖定版本並審核授權。行號表由 gimli 直接解析，addr2line 不列為必要依賴（僅作為測試中的獨立比對工具）。 |
| 介面 | CLI-first、API-first、MCP-first，所有介面共用授權、配額與資料契約。 |
| 安全 | Read-only、Default Deny、Fail Closed、Privacy by Design、Privilege Separation。 |
| 開源 | 公開核心、文件、測試與貢獻流程；專案授權待決（建議 MIT OR Apache-2.0，須完成依賴授權審核）。 |

### 2.1 三階段 Roadmap

| 階段 | 必須交付（P0） | 不在本階段 |
|---|---|---|
| 1 · Core Runtime Engine | 單一 Linux 主機及 ELF；入口及返回指令 Uprobe、DWARF 基礎、單一 source-line、Capture Plan、CLI、inspect_variable MCP、雙層 TTL、隱私與 Release 測試。 | 完整 Web UI、任意 DWARF 指令、複雜 Rust 容器、Async HTTP/SQL、bpftrace。 |
| 2 · Application Debugging Engine | 多層 Struct/受限指標鏈、Rust 型別擴充、內建 Aya 探針、Axum/Tokio/SQLx/PostgreSQL、Request Correlation、REST/SSE 與 Web Dashboard。 | 通用框架自動辨識、任意指標展開、完整多租戶及任意腳本。 |
| 3 · Extensible Diagnostics Platform | Optional bpftrace plugin、受限 DSL/AST、獨立執行器、人工審批、跨主機管理及進階治理。 | 不受限制的 AI shell、任意 eBPF 載入或通用記憶體讀取。 |

P0 = 階段發布必要；P1 = 有價值但須通過技術驗證，可延至後續次版；P2 = 候選擴充。各階段以驗收門檻推進，非固定工期承諾。

### 2.2 相容性基線（初始工程決策）

第一階段選擇 Linux x86-64、Kernel 6.6 LTS 作為測試基線、little-endian、單一已註冊的 Rust Native ELF 主程序、同一 Build 的完整 DWARF。先以明確 C ABI fixture 驗證探針，再以 Rust 原生 ABI fixture 驗證實際解析，不要求客戶改用 C ABI。Linux Kernel、權限、LSM、容器與架構的實際相容性須由能力偵測確認。macOS/Windows 僅作為開發端或 Dashboard 客戶端；eBPF Agent 運行於 Linux。ARM64、Kubernetes 與其他語言延後。

## 3. 產品架構及技術契約

### 3.1 控制面與資料面

- CLI / MCP / Web Dashboard → 共用診斷 API → Policy Engine / Session Manager。
- Binary Resolver → DWARF Resolver → 型別與位置 IR → Capture Plan Validator → Agent。
- Agent → Aya 預編譯 eBPF → 入口及返回指令 Uprobe → BPF Maps / Ring Buffer。
- Ring Buffer → 本機 Privacy Engine → Sanitized Events → CLI / MCP / SSE / 儲存（第二階段）。

對外服務與高權限 Agent 分程序；控制面不得任意指定地址或載入程式。第一階段以本機受控 IPC / Unix socket 為基線，後續跨主機以 mTLS 與短期授權計畫通訊。Agent 獨立重驗政策、目標身分及計畫，不能信任前端或 MCP 已驗證的假設。

### 3.2 模組邊界與建議技術

| 模組 | 職責與技術 |
|---|---|
| core / protocol | Domain Model、Error、API/Event 版本契約（Serde）。 |
| binary-resolver / dwarf-resolver | ELF、Build ID、symbol、line table、DIE、location list、CFI；object、gimli、rustc-demangle。 |
| capture-plan / ebpf-common | 自建有限 IR、驗證器；固定大小版本化 no_std wire layout，明確端序與上限。 |
| probe-engine / ebpf-programs | Aya、aya-ebpf；預編譯 入口及返回指令 Uprobe、maps、ring buffer、統計及卸載。 |
| agent / session-manager | 目標生命週期、TTL、併發、Watchdog、清理與 IPC；Tokio。 |
| policy-engine / privacy-engine | 欄位及目標授權、限額、脫敏、稽核；regex 僅輔助。 |
| event-pipeline / cli / mcp-server | 事件驗證、脫敏後分發、CLI、rmcp；不得繞過政策。 |
| application-adapters / builtin-probes | Phase 2：版本相容的 Axum、Tokio、SQLx 等語意適配器。 |
| control-plane / dashboard | Phase 2：Axum、REST/OpenAPI、SSE、Vue 3 + TypeScript、Monaco；PostgreSQL 管理資料，事件儲存先保持簡單。 |
| bpftrace-plugin | Phase 3：可選外部引擎；與 Aya core 完全解耦。 |

建議 Cargo workspace 管理以上模組，可先合併小型 crate，避免過早拆分。fixtures、tests、benchmarks、docs、xtask 分目錄管理。必要時第二階段接 OTLP；ClickHouse、Redis 及物件儲存不作為 MVP 必要依賴。

### 3.3 Capture Plan 契約

預編譯 BPF 程式接收經驗證的固定長度計畫，不在 Kernel 執行任意 DWARF bytecode。計畫最少包含版本、session/probe ID、目標程序身分、掛載點識別、授權欄位、位置/型別、讀取上限、單調時鐘期限、事件預算。掛載點與計畫必須一對一綁定或有無歧義的索引；不得以 PID 作為唯一索引。Agent 驗證整數溢位、操作數、型別、指標深度及完整生命週期。BPF 端仍須檢查計畫版本、目標、上限與期限；Verifier 只是 Kernel 安全防線，不等於業務資料授權。

## 4. Phase 1 功能需求及驗收

### 4.1 核心驗證（P0）

| ID | 功能需求 | 驗收標準 |
|---|---|---|
| FR-101 | 目標註冊及身分驗證 | 已授權 ELF 可註冊；比對 Build ID、artifact digest、架構及程序身分（PID + start time 等）。錯誤 Build、PID 重用、exec/restart 時拒絕或停止；不跨程序擷取。 |
| FR-102 | Aya 掛載及卸載 | 單一 ELF 可動態附加一般 Uprobe 於函式入口及經驗證的 ret 指令；目標程序不重啟、不全程序暫停。連續 100 次 start/stop 無殘留 link、map、FD 或 session（依設計保留的共用資源除外）。 |
| FR-103 | 基礎 DWARF 解析 | 解析函式 DIE、參數/區域變數、scope、PC range、location list、型別及位寬；歧義回傳候選或拒絕，不任意選取。PIE/ASLR 下正確換算 ELF file offset。 |
| FR-104 | 受限位置 IR | P0 支援 reg/breg、常數、stack_value、有限 fbreg/CFA（可解析的 CFI 規則）、plus_uconst；辨別「值」與「位置」。未支援 expression/piece/entry_value 明確回報，不退化為猜測。 |
| FR-105 | 單一 source-line Uprobe | 在 fixture 至少一個具有有效 location 的函式內部指令位置捕捉 local variable；驗證行號、作用域、指令邊界與 PC；沒有有效位置回報 unavailable。 |
| FR-106 | 基礎型別 | 支援 signed/unsigned 8/16/32/64 位、usize/isize、bool；依 DWARF 與 ABI 驗證。支援核准 C string（有界、NUL-terminated）；不回傳原始地址；無效指標、截斷或讀取錯誤有明確狀態。 |
| FR-107 | 函式耗時與回傳 | 同步非 inline fixture 的基本整數回傳與入口/返回計時；並行、遞迴或不匹配的返回不得錯配，未支援情形須標示。不得把 return 當作所有局部變數仍可用。 |
| FR-108 | Capture Plan | 無 Runtime 編譯；預編譯 Aya 程式執行受限計畫；錯誤、超量、非授權計畫於掛載前拒絕，BPF 端亦限制讀取。 |
| FR-109 | 事件管線 | 事件具 session ID、build ID、位置、型別、狀態、時間、截斷與 drop 訊息；Ring Buffer 滿時不阻塞業務，計數並呈現遺失。 |
| FR-110 | 安全 Session | 30 秒 TTL、事件限額、取消、目標退出、Agent 異常與 Watchdog 測試均通過；到期停止新增讀取並卸載。詳見第 7 節。 |
| FR-111 | Privacy | 欄位白名單、禁止敏感欄位、輸出脫敏；測試 canary secret 不出現在持久儲存、CLI/MCP、日誌及錯誤回應。 |
| FR-112 | CLI / MCP | CLI 能註冊、解析、擷取、取消、查看狀態；MCP inspect_variable 使用同一服務；拒絕任意路徑、位址、shell 或未授權目標。 |

Phase 1 P1：`&str`（pointer + length，不使用 C 字串規則）、有限單層 `&T`、分離式 DWARF（FR-113，見 §4.4）、更多 CFI 規則；不得延誤 P0。第一階段不要求支援浮點 SIMD register、所有 inlining/泛型、複雜 enum 或 async future。

### 4.2 MCP 使用者流程及介面

開發者/AI 指定已註冊 application、函式、位置與變數 → Resolver 產生可用性 → 政策驗證 → 啟動 probe → 回傳已脫敏結果或可追蹤 session ID → TTL/取消後卸載。

```json
{
  "application_id": "demo-order-service",
  "function": "calculate_total",
  "location": {"kind": "function_entry"},
  "variable": "quantity",
  "duration_seconds": 15,
  "max_events": 10
}
```

`inspect_variable` 預設只使用已註冊應用與欄位，不接受任意記憶體地址、原始 Capture Plan 或檔案路徑。輸出至少包含 session_id、status、variable/type、sanitized events、captured/dropped count、probe_detached；無事件為 no_hits，不是數值 0。MCP 可採短時同步或 session handle + 查詢/取消，須在客戶端逾時及斷線時維持 TTL 與清理。Phase 1 最少實作 inspect_variable 及取消/查詢能力；工具標示 read-only 診斷不等於無副作用（掛載需授權）。

### 4.3 Milestones

1A Aya fixture → 1B DWARF 與 Release fixture → 1C source-line 與基礎型別 → 1D Session、Privacy、CLI/MCP、基準測試。安全限制自 1A 開始生效，不得等到 1D 才加入。

### 4.4 分離式 DWARF（Phase 1 P1 提案）

| ID | 功能需求（P1） | 驗收標準 |
|---|---|---|
| FR-113 | 管理員可為已核准的執行檔指定同一 Build 的單一完整符號檔，供 Agent 解析 DWARF。 | 同一 Release fixture 經 strip 後搭配核准符號檔，擷取值須與未 strip 時逐筆相同。Build-ID 或符號檔 SHA-256 不符回覆 `build_mismatch`，指定檔案缺失回覆 `read_failed`。未指定時沿用原流程，缺少 DWARF 回覆 `no_debug_info`。下表各項均須通過。本項不列入 §9 的 Phase 1 發布門檻。 |

**核准與介面。** 管理員在政策的 `applications[].approval.debug_file` 選填一個物件，須同時提供絕對路徑 `path` 與檔案完整內容的 `sha256`（64 位十六進位字元）。缺一或格式錯誤時以 `invalid_policy` 拒絕載入政策。原有 `approval.artifact` 仍記錄實際部署 ELF 的 Build-ID 與 SHA-256。Agent 具高權限，解析輸入限管理員核准的檔案，不搜尋 `/usr/lib/debug`、不讀取 `.gnu_debuglink`、不連線至 debuginfod。CLI 與 MCP 的既有解析、擷取操作共用這份核准，請求不得指定或覆寫符號檔。控制面 HTTP API、Dashboard 與符號檔上傳不在本版範圍。

**開啟與隔離。** 註冊時沿用 FR-101，從已固定的程序目錄開啟 `/proc/<pid>/exe` 並保留目標 FD。符號檔路徑沿用 Agent 的 `open_trusted` 與 `protected` 檢查，逐層拒絕符號連結，限 root 擁有且群組與其他使用者不可寫的一般檔案。兩檔各套用既有 ELF 大小上限，先核對各自的 SHA-256，再解析同一份已驗證內容。註冊期間固定符號檔快照，禁止按路徑重開或跨不同摘要重用解析結果。指定 `debug_file` 時一律以符號檔的 DWARF 解析，即使目標 ELF 內嵌 DWARF。指定檔案驗證失敗時不得改用內嵌 DWARF。

將目標身分驗證與 DWARF 可用性檢查分開。註冊及 Agent 複核目標位址時，允許已配對的目標缺少 `.debug_info`。擴充現有 `parser_guard` 隔離工作程序的單檔輸入，僅傳入已開啟的目標與核准快照，沿用同一套離線解析器、降權、系統呼叫限制、時間與記憶體預算及回覆驗證（SEC-07）。工作程序不得自行開檔，不在高權限程序另建 DWARF 解析途徑。

**位址與掛載。** 符號檔只提供 DWARF，另讀 ELF 中繼資料核對身分及配置。註冊成功前須確認兩檔符合 §2.2，且符號檔、執行中目標 ELF 與核准紀錄的 Build-ID 均非空、逐位元組相同。按名稱一對一比對兩檔所有配置於記憶體的可執行區段（`SHF_ALLOC` 與 `SHF_EXECINSTR` 同時成立，含 `.text`），連結時位址 `sh_addr` 與長度 `sh_size` 均須一致。允許符號檔以 `SHT_NOBITS` 保留區段，不要求區段索引或檔案偏移相同。

DWARF 的函式範圍及候選 PC 須落在已核對的程式碼範圍內。沿用目標的 `build_evidence`，摘要須綁定 strip 後實際部署的 ELF。若完整 strip 移除函式符號，須由同次建置在 strip 前記錄唯一函式名稱、入口及範圍，核對 strip 前後程式碼位址及內容一致後納入核准證據。此項核對由產生 `build_evidence` 的可信任建置流程負責，Agent 不讀取 strip 前的檔案。Agent 仍以符號檔 DWARF 的函式入口獨立核對證據的入口 PC，不符時回覆 `ambiguous_symbol`。函式無法唯一識別時回覆 `ambiguous_symbol`，無法獨立驗證返回點時回覆 `unsupported_return_flow`。不得以符號檔的符號表取代上述驗證。Agent 依目標 ELF 唯一可執行且有檔案內容的 `PT_LOAD` 複核 `file_offset = p_offset + (PC − p_vaddr)`，檢查溢位及 `p_filesz` 邊界。指令解碼、返回點複核及 Uprobe 掛載均使用目標執行檔，掛載前重驗程序身分。

| 驗收項目 | 測試與預期結果 |
|---|---|
| 同一 Build 的真值 | 在 Linux 6.6 x86-64，以同一 PIE Release ELF 執行 `objcopy --only-keep-debug`，再分別產生 `--strip-debug` 與 `--strip-all` 副本。開啟 ASLR，對原檔及兩份配對目標，以相同輸入核對入口參數、原始碼行區域變數及回傳值。依 NFR-01 至少 100 筆已知案例，逐筆核對值與狀態，並確認探針掛在目標 inode 的正確偏移。 |
| 身分與配置 | 分別使用不同 Build-ID 但摘要已核准的符號檔、同 Build-ID 但 SHA-256 不符的檔案，以及保持 Build-ID 並重新核准摘要後改動 `.text` 位址或長度的檔案。三者均回覆 `build_mismatch`。缺少 Build-ID、程式碼區段缺漏或無法唯一配對亦同。另以取自不同建置的入口 PC、但摘要已綁定部署 ELF 的 `build_evidence` 測試 `--strip-all` 目標，須回覆 `ambiguous_symbol`。 |
| 檔案與隔離 | 指定檔案缺失或無法讀取回覆 `read_failed`，連結或不受信任的路徑回覆 `unauthorized`。註冊後替換路徑不得改變已核准的解析內容。以核准摘要的畸形 DWARF 驗證隔離與 `malformed_dwarf`，解析超限回覆 `resolver_limit`。 |
| 未指定與禁止探索 | 省略 `debug_file` 時，內嵌 DWARF 仍可擷取。缺少 `.debug_info` 的目標即使有可用的 debuglink、系統符號檔或 debuginfod，也須回覆 `no_debug_info`，確認無探索開檔或網路請求。指定的符號檔若不屬下列不支援格式，但缺少或只有空的 `.debug_info`，亦回覆 `no_debug_info`。 |
| 不支援的格式 | 本版只接受 `objcopy --only-keep-debug` 產生的單一完整、未壓縮符號檔。分別測試 split DWARF 的 `.dwo`、`.dwp` 與需外部單元的骨架檔，以及 `SHF_COMPRESSED`、GNU `.zdebug_*` 壓縮除錯區段，均回覆新增錯誤碼 `unsupported_debug_format`。摘要驗證後先辨識這些格式，避免誤報缺少 Build-ID 或 DWARF。不得追查外部單元或解壓。隔離工作程序、Agent 與 CLI/MCP 須原樣傳遞此錯誤碼。 |
| 介面與稽核 | CLI 與 MCP 對相同核准欄位取得相同結果，傳入符號檔路徑或摘要均回覆 `invalid_request`。依 SEC-08 核對 `audit.jsonl` 的註冊、掛載與停止紀錄，分欄記錄目標及符號檔的 SHA-256，符號檔摘要須與 approval 一致，不記路徑或檔案內容。所有拒絕案例均不得建立擷取 session 或掛載探針。 |

## 5. Phase 2 功能需求及驗收

| ID | 功能需求（P0） | 驗收標準 |
|---|---|---|
| FR-201 | 多層 Struct / 指標鏈 | DWARF 解析成員位移與 pointer 解參照；在已知 fixture 精確讀取 `order.customer.id` 等核准欄位；不讀取相鄰未授權欄位。循環、NULL、溢位或超深路徑安全拒絕。 |
| FR-202 | Rust 型別 | 支援巢狀 Struct、已驗證的 `&str`、`String`、有限 `Vec` 與已核准 reference/Box；依具體 Build 驗證 layout、長度、有效 UTF-8 與截斷。Option/Result、f32/f64 可列 P1，未驗證不宣稱支援。 |
| FR-203 | Built-in Probe Registry | Aya 預編譯標準探針，含同步函式延遲、HTTP 延遲/狀態分佈、SQL 慢查詢時間。每個 adapter 公布版本、符號與前置條件；版本不匹配時拒絕啟用。 |
| FR-204 | Async Context | Axum + Tokio + SQLx fixture 下區分 Future creation、poll、ready、取消及 wall-clock；請求歸屬只使用應用明示的 request_id（可由已驗證的 OTel context 提供）。TID 可作為執行位置的中繼資料輸出至 `execution.thread_id`；產品、API 與 UI 不得以 TID 作為請求關聯鍵。缺少 request_id 時保留 unknown。 |
| FR-205 | HTTP / SQL 診斷 | 同一 request 可串聯 handler 與 DB span；能識別測試注入的慢查詢。HTTP/2、多路復用、TLS、無 context 時不錯配；不能辨識則標示 unknown。預設僅 metadata、延遲、正規化查詢指紋，不讀取 body、headers、SQL 參數。 |
| FR-206 | API 與 SSE | 版本化 REST/OpenAPI，提供應用、build、symbols、probe、session、audit；SSE 僅已授權脫敏資料，具事件序號、重連、drop/缺口提示及背壓。 |
| FR-207 | Web Dashboard | Application/Process Explorer、Source Viewer、Variable Inspector、Request Timeline、Probe Manager、Audit；可選行、欄位、TTL，查閱結果、狀態與取消。UI 不能繞過 API 授權。 |
| FR-208 | Symbol Registry | 上傳/註冊符號及 source revision；驗證 artifact digest/Build ID，限制檔案大小及解析資源；相符才可顯示 source/掛載。 |
| FR-209 | 管理及整合 | RBAC、OIDC 或等效身份、稽核查詢、撤銷、事件保留；OTLP 可選整合，僅輸出已脫敏事件。 |

Phase 2 的 Axum／Tokio／SQLx adapter 採用版本化 marker ABI。應用提供 request context、同步與 HTTP／SQL 耗時、HTTP 狀態及 Future 生命週期；Aya 從已驗證 build 的 marker 參數擷取這些量測。登錄時應驗證 ABI 描述與 build 身分。此模式需要應用埋點，應用端量測的準確度以獨立 fixture 真值檢驗。

Marker 的高 32 位元保存應用提供的 request ID，0 表示 unknown。ID 在同一個目標程序生命週期內不得重用；本 fixture 耗盡 ID 時停止配置並回覆 HTTP 503。跨 session 的查詢仍須綁定 application、build 與程序身分。客戶端的驗收資料獨立於正式 marker 欄位。

Phase 2 的 SQL 指紋表僅涵蓋本 fixture 已註冊的兩種 PostgreSQL 預備陳述式。應用回報陳述式代碼，agent 查表輸出指紋，未定義的代碼回報 `invalid_marker`。新查詢形狀需要新增受核准的對照與驗證案例；目前沒有通用 SQL 正規化器。

FR-203–205 的關聯率、錯配、遺失與狀態分佈須以 agent 實際輸出對照客戶端回執計算，unknown、缺筆與重複需分別列示。每個 session 維持最多 100 筆。功能驗證可將 1,000 個請求分成十批，每批 100 並行並驗證實際重疊；NFR-03 仍使用規定的連續量測視窗。

### 5.1 內建探針優先序

P0：同步函式延遲、Axum/Hyper HTTP request latency、SQLx/PostgreSQL 慢查詢、Tokio context adapter；P1：Process、Syscall、TCP、Memory allocation、Mutex、stack traces；P2：更多 framework、通用 profiling、TLS 診斷。非必要不讀取明文 payload。所有 adapter 須依版本/Build 驗證，不以函式名稱猜測 ABI。

### 5.2 真實 Web 情境驗收

測試 Axum 服務發出 1,000 個具有唯一測試 ID 的 HTTP 請求（含至少 100 個同時進行的請求），注入已知延遲、錯誤、取消與跨 worker 運行。至少 100 個獨立驗證的 async context 事件須正確關聯；零跨 request 錯配；未知關聯明確計數。指定慢查詢可在 Timeline 找到，原始參數與敏感字串未輸出。報告可關聯比例及遺失比例；初始受支援 fixture 的可關聯率目標 ≥ 95%。允許選用 tracing/OpenTelemetry 或最小應用 adapter，但必須清楚揭露前置埋點要求。無埋點模式不可宣稱具完整 request 語意。

### 5.3 Dashboard 體驗

Dashboard 主流程：選擇 application/build → 查詢可用 source location/variable → 顯示授權及可用性 → 送出擷取 → 即時查看已脫敏事件及缺口 → 取消或自動到期。禁止顯示無效值為 0、假定成功或在尚未卸載時顯示已卸載。管理員可查看操作人、核准者、目標、計畫摘要、用量及終止原因。

### 5.4 條件式觸發（Phase 2 P1 提案）

| ID | 功能需求（P1 提案） | 驗收標準 |
|---|---|---|
| FR-210 | 請求端可在擷取請求中，對已核准欄位本身指定一個比較運算子與一個常數，沿用該欄位的授權，無須額外核准。 | 在函式入口與原始碼行，以已知 fixture 驗證下表的比較結果、錯誤碼及 session 計數。eBPF 先判定條件，再依 §7.1 管理員設定的取樣率對符合者取樣。「條件永不成立」配對須通過 NFR-03。本提案不列入 §9 的 Phase 2 發布門檻。 |

| 驗收項目 | 測試與預期結果 |
|---|---|
| 比較與型別 | 支援 `==`、`!=`、`<`、`<=`、`>`、`>=`。依欄位的 DWARF 型別與位寬解讀整數及檢查常數範圍。有號案例含最小值、−1、0 與最大值；無號案例含 0 與最大值（含 `u64::MAX > 0`）。對每個運算子核對相等與不等的結果。布林常數限 `false`、`true`，順序為 `false < true`。 |
| 請求驗證 | 未核准欄位回覆 `unauthorized`。對另一欄位下條件、串接多個比較、未知運算子、常數型別不符或超出欄位範圍，均回覆 `invalid_request`。字串、Vec 及其他非整數、非布林欄位回覆 `unsupported_type`；回傳值及其他非入口、非原始碼行的位置回覆 `unsupported_location`；內建探針附帶條件回覆 `invalid_request`。上述拒絕均在掛載前完成。 |
| 命中與計數 | 附帶條件時，eBPF 在有效 session 的每次命中讀取核准欄位一次，以同一讀值比較及擷取。不符合時只累加該 session 的 `condition_unmatched`，由 status 回報；不寫 ring buffer、不扣 100 筆事件額度，也不計為 drop。以 100% 取樣依序送入 101 次不符合、1 次符合的命中，須只收到最後 1 筆事件，且不符合計數為 101。調低政策取樣率時，符合者仍須經過取樣，未被抽中的符合者不得計入 `condition_unmatched`。 |
| 讀取失敗 | 附帶條件時，讀取失敗表示條件無法判定，不以預設值比較。注入讀取失敗並驗證兩種取樣結果：依管理員取樣率抽中時才產生 `read_failed` 事件，扣 1 筆額度，status 的 `read_failed` 計數增加 1；未抽中時不產生事件、不扣額度，該計數維持原值。兩種結果均不得增加 `condition_unmatched`。 |
| 無條件請求回歸 | 省略條件時沿用先取樣、抽中才讀取的路徑，每次命中成本須與現行相同。以 fixture 驗證未抽中的命中不執行欄位讀取，並重跑既有無條件 NFR-03 配對，核對每次命中的額外 CPU 成本。 |
| 稽核與狀態 | 依 SEC-08，條件屬於擷取計畫。以 CLI 或 MCP 掛載附帶條件的 session，再以同一 session ID 核對 `audit.jsonl` 的掛載紀錄及 status 回覆，兩者均須列出本次實際採用的運算子與常數。 |
| 介面範圍 | 本版僅 CLI 與 MCP 支援條件式觸發。控制面 HTTP API 收到帶條件的請求須回覆 `invalid_request`，且不得建立審批計畫或 session。OpenAPI 須反映此限制；Dashboard 不提供條件設定，也不送出帶條件的請求。 |
| 效能 | 在 `tests/acceptance/benchmark.py` 新增無探針基線與「同一欄位、條件永不成立」探針的五組配對。以 fixture 真值核對不符合計數等於有效視窗命中數、事件與 drop 均為 0。沿用 NFR-03 的環境、流量、視窗、取樣率、相對門檻及 §9.2 量測前鎖定的每次命中 CPU 上限。 |

## 6. Phase 3 功能需求及驗收

| ID | 功能需求（P0） | 驗收標準 |
|---|---|---|
| FR-301 | Optional bpftrace | Plugin 可獨立安裝、啟用及移除；未安裝時 Phase 1/2 功能、測試與建置正常。Production 預設停用，禁止 AI 自動執行任意腳本。 |
| FR-302 | Restricted DSL / AST | 採封閉的允許語法/探針/函式集合；可信 parser 驗證全部 AST，或由受限 DSL 生成核准腳本。拒絕未知語法、危險 helper、任意路徑、命令、非核准目標與擷取欄位；不能用 Regex 取代解析。 |
| FR-303 | 隔離及配額 | 獨立 worker、最小可用 capabilities、受控環境、固定 argv（不經 shell）、資源與事件上限、獨立 Watchdog。逾時、取消、崩潰清除 process tree 與相關探針。 |
| FR-304 | 人工審批 | 高風險腳本與具敏感風險的動態診斷須獨立授權。核准綁定計畫摘要/hash、目標、TTL 與角色；更改任何關鍵欄位須重新核准。 |
| FR-305 | 多主機治理 | mTLS、Agent 身分註冊、短期授權、重放防護、租戶及服務範圍隔離、集中式稽核；網路斷線仍由本機 TTL 與政策強制執行。 |
| FR-306 | 安全發布 | 沙盒負向測試、壓力測試、外部或獨立安全審查完成；任何無法證明可控的腳本模式只開放隔離的測試環境，不開放 Production。 |

### 6.1 執行模式與權限

| 模式 | 引擎 | 使用條件 |
|---|---|---|
| Safe | Aya 預編譯標準探針 | 已授權的目標與配額；低風險操作。 |
| Dynamic | Aya + 自建 DWARF Capture Plan | 受控欄位與計畫；依政策自動或人工核准。 |
| Expert | 可選 bpftrace plugin | 嚴格白名單、人工審批、隔離；Production 預設關閉。 |

bpftrace 的安全模式及 BPF Verifier 並非完整沙盒。若無法可靠限制腳本的讀取範圍、事件率或資源，該能力不得列為 Production-ready；可繼續以 Aya 核心交付產品。Kubernetes 與其他語言支援為 Phase 3 後續 P1/P2，不作為初始發布必要條件。

## 7. 安全、隱私及可靠性需求

| ID | 強制要求 | 驗收 / 測試 |
|---|---|---|
| SEC-01 | 最小權限及目標隔離 | Web/MCP/CLI 無高權限；Agent 依 host policy 授權；跨服務、跨使用者、PID 重用、未註冊 target、符號不一致均拒絕。 |
| SEC-02 | 擷取前資料治理 | 目標、變數及 member path 白名單；敏感及未知欄位預設拒絕。不允許任意位址、記憶體 dump、目標寫入、原始指標輸出。 |
| SEC-03 | 擷取後脫敏 | 本機先做型別及格式驗證、欄位策略、regex/secret/PII 偵測，必要時整欄遮罩 `<REDACTED>`；錯誤與無法判斷的輸出 fail closed。 |
| SEC-04 | 原始資料邊界 | Ring Buffer 原始資料不得持久化或傳出 Agent，限制存取、避免 debug log/crash dump；原始 bytes 短暫存在不代表已脫敏。使用 canary 掃描外部輸出與儲存。 |
| SEC-05 | 雙層 TTL | BPF 以單調時間到期後不開始新讀取；Agent 卸載 link、回收 session 資源；Watchdog 監控故障。避免 pin 住動態 link 或遺留 FD；若使用 pin，須有明確回收流程。 |
| SEC-06 | 資源及緊急停用 | 每 probe、session、process 設事件/記憶體/併發上限；預算耗盡、效能惡化、停止命令均停止擷取並清理；配額不因多 client 競爭失效。 |
| SEC-07 | 不可信輸入 | DWARF/ELF、MCP 參數、字串及事件一律不可信；限制解析時間/大小，fuzz parser/validator；LLM 將內容視為資料而非指令。 |
| SEC-08 | 稽核及保留 | 記錄 actor、approval、target/build、欄位、policy、時間、結果、drop/stop 原因；不記錄 raw snapshot。Phase 1 本機受控記錄，Phase 2 管理介面；設定刪除策略。 |
| SEC-09 | 供應鏈 | Cargo.lock、SBOM、依賴/授權/漏洞掃描、CI 測試及發布校驗；高風險漏洞未處理不得發布，例外需具理由與核准。 |

### 7.1 初始限額（提案，待 PoC 實測）

| 參數 | 預設 / 上限 |
|---|---|
| Session 時間 | 預設 15 秒，硬上限 30 秒；不得自動無限續期。 |
| Event Budget | 每 session 最多 100 筆、每秒 100 筆；競爭下仍不可超過硬上限。 |
| Sample / Snapshot | 預設 1%（fixture 可明確設 100%）；高頻函式可由管理員設定低於 1% 的取樣率（最小刻度 0.01%），調低取樣不需額外核准；每 snapshot ≤ 1 KiB；Ring Buffer 容量另設固定上限。 |
| 字串 / 指標 | 256 bytes；Phase 1 最多單層核准讀取，Phase 2 最深 3 層、最多 16 個 plan operation、集合最多 16 元素。 |
| 併發 / 保留 | 每程序動態 probe 配額上限為 5，入口或行擷取計 1，返回擷取計 2；Phase 1 snapshot 僅 session 記憶體；Phase 2 提案：snapshot 24 小時、稽核 90 天，可依組織政策縮短或調整。 |

上述限制是待驗證的產品初始值，調高需明確權限和重新測試。Sampling 不能消除 Uprobe 觸發成本；需以實際 hit rate、CPU 與 latency 控制風險。FR-210 提案在取樣前判定條件，因此即使取樣率低，每次命中仍須讀取核准欄位。這項讀取與比較的額外 CPU 成本尚未量測。

## 8. 非功能需求、測試及發布門檻

### 8.1 可量測驗收（暫定工程目標，不是實測結果）

| ID | 指標 | 驗收目標與方法 |
|---|---|---|
| NFR-01 | 擷取正確性 | 支援矩陣至少 100 筆已知輸入/回傳/局部變數案例；所有宣告成功的值 100% 正確；無法取得一律有狀態；必要 P0 fixture 覆蓋全部通過。 |
| NFR-02 | 探針清理 | TTL 後不得開始新讀取（容許到期前已開始事件標記）；正常情況 ≤ 1 秒卸載，故障測試 ≤ 5 秒回收（host 存活前提），驗證 link/FD/map。 |
| NFR-03 | 效能 | 同步 fixture 每次請求在探測函式外做固定 50,000 次整數雜湊（待無探針校準，目標約 100 µs CPU／請求），1 個 probe、1,000 hits/s、單一不中斷 session（TTL 30 秒）；TTL 自掛載起算，量測視窗取其中 29 秒；取樣率 0.25%（預期約 72 筆事件，使隨機波動下耗盡 §7.1 的 100 筆上限的機率低於 0.1%），不得以多個 session 接續或調高事件上限達成；相對無 probe 基線，CPU 使用量相對增加 ≤ 5%、P95 latency 增幅 ≤ 5%、P99 ≤ 10%，每次命中額外 CPU < 5 µs（提議值，實測後定案），無非預期錯誤。 |
| NFR-04 | 資源可控 | 壓測至 10,000 hits/s 或環境安全上限，記錄 CPU、P95/P99、RSS、ring drops；超預算可停止並恢復基線。Ring 滿時不阻塞服務；drop count 可觀測。 |
| NFR-05 | 可維護性 | cargo fmt、clippy（專案訂定 warnings 政策）、單元/整合/安全測試全部通過；公開 API 與 wire schema 有版本、錯誤碼與相容性測試。 |
| NFR-06 | 可重現性 | CI 固定 Rust toolchain 與依賴；Linux privileged fixture 在隔離 VM/runner 執行；記錄 kernel、CPU、rustc、flags、artifact digest、BPF 版本、測試輸出。 |
| NFR-07 | 安全 | 未授權及敏感資料 canary 負向測試零非預期成功；沒有未解決的重大安全缺陷；所有高權限操作可稽核。 |

NFR-03 使用同一硬體、固定流量與版本，預熱後至少 5 次配對測試；報告中位數及最差值，並保留原始測量資料。以同步 Rust fixture（Phase 1）及 Axum HTTP fixture（Phase 2）分別測量；低基線 CPU 的相對值需同時報告絕對差。若硬體無法達到 1,000 hits/s，須明確標註未達，不得直接宣稱通過。目標不構成所有工作負載的 SLA。

### 8.2 相容性與負向測試矩陣

| 測試族群 | 必須驗證 |
|---|---|
| 編譯組合 | P0：opt-level 0/1/2/3 + 完整 DWARF、Rust/C ABI fixture、PIE/ASLR；P1：LTO、獨立符號；無符號版本必須明確降級/拒絕。 |
| 解析及型別 | 作用域遮蔽、同名函式、常數/暫存器/stack、invalid PC、optimized out、unsupported op、錯誤端序/型別。 |
| 程序及資源 | PID reuse、exec、exit、取消、Agent SIGKILL、Controller 斷線、ring full、map full、併發 session、遞迴及返回錯配。 |
| 安全 | 未授權 caller、錯誤 build、越界、超深指標、malformed ELF/DWARF/plan、secret canary、prompt injection、不當腳本。 |
| 應用情境 | Phase 2：Async poll/cancel、跨 thread、HTTP 併發、SQL 慢查詢、無 trace context、UI 斷線、RBAC；Phase 3：審批變更、網路斷線、腳本逃逸測試。 |

Release fixture 必須保留至少一個可驗證局部變數：`opt-level = 3`、`debug = 2`、`strip = "none"` 作為建置起點。即使有完整 DWARF，最佳化仍可能消除變數；將 unsupported/optimized_out 納入測試，不把它們算作成功擷取。發行後可選用分離符號的部署方式。

## 9. Definition of Done 與發布決策

| Gate | 必要條件（全部滿足才可發布） | 驗收證據 |
|---|---|---|
| Phase 1 | FR-101–112、SEC-01–09 適用項、NFR-01–07；至少一個原生 Rust Release fixture 可正確讀取 local variable；CLI/MCP end-to-end；TTL、故障與脫敏通過。 | CI、fixture truth table、probe cleanup report、負向測試、benchmark、相容性矩陣。 |
| Phase 2 | FR-201–209；Phase 1 全部回歸；真實 Web 情境、關聯率、零錯配與 Dashboard end-to-end；API 權限及資料邊界測試通過。 | HTTP/SQL trace fixture、UI E2E、API/authorization 測試、更新 benchmark。 |
| Phase 3 | FR-301–306；Phase 1/2 回歸；獨立安全審查、sandbox 負向測試、多主機隔離與斷線 TTL 通過。 | 安全審查紀錄、插件隔離報告、跨主機及審批測試、更新 SBOM。 |

任何 P0 未達即不得將該階段標記完成；錯誤擷取值、未授權記憶體讀取、敏感資料外流、無法停止的探針屬 release blocker。P1/P2 未完成可延期，須在 release notes 標明。開發團隊應將每個 FR/SEC/NFR 對應 GitHub Issue、PR、測試與證據，並由負責人簽核。驗收只接受可重複執行的測試或可稽核紀錄，不以 Demo 截圖代替。

### 9.1 錯誤及生命週期契約

Session：requested → validated → active → stopping → completed / failed / cancelled / expired；只有確認資源卸載後才宣告 `probe_detached=true`。主要錯誤碼：`unauthorized`、`build_mismatch`、`target_exited`、`ambiguous_symbol`、`no_debug_info`、`unsupported_debug_format`（FR-113）、`optimized_out`、`unsupported_location`、`unsupported_type`、`read_failed`、`quota_exceeded`、`no_hits`、`redacted`。事件狀態與 Session 狀態分開，資料遺失與截斷不可靜默處理。

### 9.2 風險及待決事項

| 風險 / 決策 | 處置 |
|---|---|
| Release DWARF 不完整、原生 ABI 不穩定 | PC-specific resolver、真值 fixture、公開支援矩陣；不保證任意變數。 |
| Async request correlation | 以可驗證 context 為準；必要時可選埋點，未知則不建立關聯。 |
| 高頻 Uprobe trap / return 配對 | 預算、硬上限、基準測試、kill switch；支援有限 return 模式。 |
| 高權限 Agent / parser | 權限分離、隔離、fuzz、核准及外部安全審查。 |
| bpftrace 沙盒不可充分證明 | Optional、預設關閉；未通過審查則限定測試環境。 |
| NFR-03 參考工作負載與環境（已決議） | 先在 GitHub-hosted Linux 直接測量輕量 fixture 的 count-only 成本。再以無探針基線校準固定運算次數，量測前鎖定並記錄。五組均報相對增幅、基線 CPU 與每次命中的額外 CPU。正式驗收使用專屬 vCPU 或實體 x86-64 Linux 6.6，直接執行。共用 runner、其他核心及巢狀虛擬化僅供參考。 |
| FR-107 同步回傳與展開（已決議） | x86-64 使用一般 uprobe 掛在入口及所有可證明的近端 ret。返回位址不被替換，panic 穿越 frame 時不產生正常返回事件。以執行緒和該次呼叫的堆疊位置配對 RAX 與耗時，有限 LRU 表回收未返回紀錄。對尾呼叫、無法確認的冷區段出口或非標準返回回覆明確錯誤。分支跳回入口時回覆 `unsupported_return_flow`，避免覆寫本次呼叫的起始時間。每個程序共五個配額，入口或行探針各計一個，回傳擷取固定計兩個（一次進入、一次正常返回）。每個函式最多支援 64 個返回點。 |
| NFR-03 與 §7.1 事件上限衝突（已決議） | 原訂 1% 取樣於 1,000 hits/s 下 30 秒約產生 300 筆事件，超過單一 session 100 筆上限，session 約 10 秒即停止。決議：維持 100 筆上限，改以 0.25% 取樣率在單一 30 秒 session 內完成 29 秒量測（0.3% 時每組約 9% 機率因隨機波動耗盡額度）；每次命中的 trap 成本與取樣率無關，量測仍反映掛載開銷。 |
| 敏感名稱一律拒絕（已決議） | 整數與布林值沒有內容可供檢查，名稱是唯一的敏感訊號；函式名稱也納入，因為 `verify_pin(value)` 這類參數名稱本身不含敏感字。決議：Phase 1 維持無例外拒絕，命中時整份政策載入失敗並於 stderr 指出該欄位；`cache_key`、`session_id`、`create_session` 等常見名稱因此無法核准，列為已知限制。需獨立核准的例外機制併入 FR-304（Phase 3），不在 Phase 1 以單一管理員旗標實作。 |
| 相依授權清單（已決議） | 允許清單加入 BSD-3-Clause 與 ISC。兩者皆為寬鬆授權，與建議的專案授權 MIT OR Apache-2.0 相容；涉及的 ring、untrusted、rustls-webpki、subtle、matchit、simple_asn1 是 TLS、JWT 與 Axum 路由的基礎相依，沒有同等成熟的替代品。Copyleft 授權維持排除，新增其他授權類別須另行決議。發布二進位檔時須隨附第三方授權聲明（BSD-3-Clause 要求保留著作權聲明），列為發布檢查項目。 |
| FR-304 HTTP 審批預覽（已決議） | 控制面的 `POST /api/v1/approvals/{actor}` 保留於 Phase 2 程式碼，預設停用：僅在 application 設定 `approval_reviewer` 時生效，未設定時行為與 Phase 2 相同。它不計入 Phase 2 驗收，也不代表 FR-304 完成；高風險腳本審批與敏感名稱例外仍屬 Phase 3。 |
| NFR-03 判定規則（已決議） | 判定規則在量測前鎖定，不依結果調整。於專屬 vCPU 或實體 x86-64 Linux 6.6 直接執行 count-only 量測：若每次命中 < 5 µs，維持現行提議值並執行正式五組配對。若 ≥ 5 µs，表示該值低於 uprobe 本身的成本下限（GitHub-hosted 直接執行的參考值為中位數 5.86 µs），絕對上限改為「不高於同機 count-only 中位數的 1.5 倍」，相對門檻（CPU ≤ 5%、P95 ≤ 5%、P99 ≤ 10%）不變。量測完成前 Phase 1 與 Phase 2 標示為「功能驗證通過、未發布」；此項不阻擋合併，阻擋發布。 |
| addr2line 未採用（已決議） | Resolver 需要逐列檢查 is_stmt、指令邊界與不連續 PC 範圍，直接使用 gimli 行號程式；addr2line 的查詢介面不提供這些資訊，故自必要函式庫移除。 |
| 開源治理、SLO、資料保留 | 專案名稱、授權、支持矩陣、正式效能 SLO、維護者/審查人、保留政策待產品方確認。 |

### 9.3 參考資料及規格狀態

- Aya： https://github.com/aya-rs/aya ；UProbe API：https://docs.rs/aya/latest/aya/programs/uprobe/struct.UProbe.html
- gimli： https://docs.rs/gimli/latest/gimli/read/struct.Evaluation.html ；DWARF：https://dwarfstd.org/
- Cargo Profiles： https://doc.rust-lang.org/cargo/reference/profiles.html
- MCP Rust SDK： https://github.com/modelcontextprotocol/rust-sdk
- bpftrace： https://bpftrace.org/docs/

本 PRD 依已確認之自主開發與三階段策略整理；技術選型與限制包含待驗證的建議值。尚未執行 PoC、效能或安全測試，沒有宣稱任何功能已完成。架構與相容性須以實際鎖定的依賴版本、Kernel 及測試結果為準。
