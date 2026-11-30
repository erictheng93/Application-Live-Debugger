# Application Live Debugger

以 Rust、Aya 和 DWARF 診斷已執行的 Linux 程序。Phase 1 的支援基線是 little-endian x86-64、Linux 6.6、保留完整 DWARF 的單一 ELF。發布門檻與測量結果見[驗收紀錄](docs/phase-1-acceptance.md)，需求來源見 [PRD §9](PRD.md)。

## Phase 2 開發版

Phase 2 增加巢狀欄位擷取、Web 診斷探針、HTTP API 與 Dashboard。開啟 Dashboard 前先依控制面說明註冊身分、受核准程序、符號與來源。功能驗收、效能量測條件與發布狀態收錄於[Phase 2 稽核紀錄](docs/phase-2-acceptance.md)。[控制面與 Dashboard](control-plane/README.md) · [Web fixture 與內建探針](trace/README.md)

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

## 啟動診斷服務

使用 `cargo build --locked --release --target x86_64-unknown-linux-musl --bins` 建置執行檔，以 `probe/build-ebpf.sh` 產生 `probe/target/bpfel-unknown-none/release/ald-ebpf`。以下服務端步驟在受支援的 Linux 主機執行。

1. 管理員以 `ald-artifact APPROVED_ELF` 取得受核准檔案的 Build ID 和 SHA-256。從可信任的程序管理器確認目標 PID、UID、開機識別碼與啟動時間。開機識別碼位於 `/proc/sys/kernel/random/boot_id`，啟動時間是 `/proc/PID/stat` 的第 22 欄。
2. 建立 root 擁有的政策檔與執行目錄。將以下範例的識別值替換為當次核准紀錄。`actor_uid` 指操作 CLI/MCP 的使用者，`uid` 指應用程序。`approval.gid`（選填）是應用程序必須具有的 GID：設定時，程序的 real、effective、saved 與 filesystem GID 都必須等於此值；省略時四者必須彼此相同，因此僅以 UID 核准的政策不會涵蓋經 set-group-ID 提權的程序。政策與 BPF 物件僅允許管理員寫入。
3. 以管理員身分執行 `ald-agent /etc/ald/policy.json /opt/ald/ald-ebpf /run/ald`。讓獲授權的使用者可穿越執行目錄。Socket 使用對端 UID 驗證身分。

```json
{
  "version": 1,
  "policy_id": "fixture-review",
  "applications": [{
    "application_id": "fixture",
    "actor_uid": 1000,
    "approval_ref": "CHG-0001",
    "approval": {
      "boot_id": "<boot-id>", "pid": 1234, "uid": 1001, "start_time_ticks": 12345,
      "artifact": {"build_id": "<build-id>", "sha256": "<sha256>"},
      "build_evidence": {
        "sha256": "<sha256>",
        "distinct_functions": {"ald_fixture::calculate_total": 104416}
      }
    },
    "fields": [{
      "application_id": "fixture", "function": "calculate_total",
      "variable": "subtotal", "location": {"kind": "source_line", "line": 15}
    }]
  }]
}
```

建置端須提供核准函式的完整名稱與連結時入口 PC。上例的 104416 僅適用於產生該位址的 fixture。由可信任建置流程確認涉及的編譯單元停用函式合併、連結器停用 ICF，並為最終 ELF 的 SHA-256 產生 `build_evidence`。管理員從該流程取得並核准紀錄。缺少證據、同址有多個函式符號或無法核對唯一名稱時，擷取回覆 `ambiguous_symbol`。離線 `ald-artifact ELF FUNCTION VARIABLE` 從 `ELF.ald-build.json` 讀取同格式的建置紀錄。


同步回傳值與耗時（FR-107）使用入口與返回指令的一般 uprobe。正常返回以同一執行緒、同一呼叫框架的入口時間配對 RAX；panic 展開略過該框架的返回點。可驗證的 panic=unwind 函式也可擷取。分支跳回入口時回覆 `unsupported_return_flow`。尾呼叫或無法證明完整返回路徑時會在掛載前拒絕。

## 取得快照

以 `actor_uid` 執行下列指令。先把政策中核准的單一欄位物件存為 `request.json`，可以加入 `duration_seconds` 與 `max_events`。預設取樣率為 1%。管理員可於 application 設定 `sample_percent`（百分比數字，範圍 0.01 至 100，最小刻度 0.01，例如高頻函式設 `0.3`，fixture 測試設 `100`）；超出範圍或不是 0.01 的倍數時拒絕整份政策。調低取樣不需額外核准，其他限額不變（PRD §7.1）。

```sh
ald register fixture
ald resolve < request.json
ald inspect < request.json
ald status SESSION_ID
ald cancel SESSION_ID
```

MCP 用戶端透過 stdio 啟動 `ald-mcp`，可呼叫 `inspect_variable`、`session_status`、`cancel_session`。CLI 與 MCP 預設連線至 `/run/ald/agent.sock`，測試可設 `ALD_SOCKET`。同一 UID 可取得自己的 session。到期、額度耗盡或取消都會觸發卸載。結果包含 application、函式、型別、位置、狀態、時間及 drop 計數。`captured` 只計算狀態為 captured 的事件，`not_captured` 依 `read_failed`、`redacted`、`truncated`、`unmatched_return` 分別計數。`no_hits` 表示期限內未取得事件。每個 session 的 `max_events` 最多 100（§7.1）。同一程序共有 5 個探針配額，入口或行擷取各佔 1 個，返回擷取固定佔 2 個，超出時回覆 `quota_exceeded`。錯誤碼及 session 狀態的完整清單定義於 `src/protocol.rs` 的 `ERROR_CODES` 與 `SESSION_STATES`；其他內部原因只寫入稽核紀錄，對外回覆 `agent_failed`。Socket 回覆格式為 `{"version":1,"response":{...}}`，任一端收到其他版本即回覆 `version_mismatch`。MCP 工具的 agent 錯誤以 `isError: true` 的結構化結果 `{"status":"error","error":CODE}` 回傳。

`approval_ref`（選填，英數與 `-_.:$`，最多 128 字元）是管理員核准紀錄的編號，會寫入每筆稽核紀錄。政策載入時，函式或變數名稱含敏感字詞即拒絕整份政策，例如 password、passwd、secret、token、credential、cookie、apikey、authorization，或完整單字 pin、cvv、ssn、card、auth、session、key、private、otp、jwt（以 `_`、`::`、數字及大小寫切分單字）。被拒絕的欄位會以 `sensitive_field: 函式.變數` 印在 stderr；Phase 1 沒有例外機制。

C 字串需要逐欄位授權。在 application 設定 `"public_strings": [{"function": "calculate_total", "variable": "state", "location": {"kind": "function_entry"}, "literals": ["ready", "pending"]}]`，且該函式、變數及位置必須正好對應一個已核准欄位。舊的以變數名稱為鍵的物件格式會讓同名變數在所有函式都能解碼，因此政策載入會拒絕。有效字串只有符合公開標籤規則且在清單中才會輸出。其餘內容整欄遮罩。快照在程序記憶體中保留至 session 結束後約 60 秒。掛載前會先將核准資料寫入執行目錄的 `audit.jsonl` 並同步至磁碟。取消會先卸載，再確認稽核寫入結果。操作紀錄滿 4 MiB 時封存為 `audit.previous.jsonl`。封存檔仍在且目前檔案進入最後 512 KiB 時，新的註冊與掛載會回覆 `audit_failed`，剩餘空間保留給結束紀錄。封存檔仍在時，目前檔案扣除兩份 512 KiB 保留後，由政策中的 actor 均分。每次核准掛載另預扣 4 KiB 給結束紀錄。額度用盡的 actor 再註冊或掛載會回覆 `quota_exceeded`，其他 actor 的額度不受影響，結束紀錄照常寫入。Agent 重啟時依目前檔案重新計算各 actor 用量。管理員應定期將封存檔移至受控儲存以恢復接收。政策拒絕另依使用者、操作和原因計數，每秒彙寫至 `denials.jsonl`，上限為目前及上一個各 4 MiB 的檔案。程序異常終止時，尚在記憶體中的拒絕計數可能遺失。

## 管理員停用與效能保護

管理員可執行 `touch /run/ald/capture.disabled`（自訂執行目錄時替換路徑）。Agent 拒絕新的擷取；進行中的 session 每約 250 ms 檢查停用狀態，即使沒有命中也會卸載。使用 `ald status SESSION_ID` 確認 `emergency_disabled` 及 `probe_detached: true`。卸載前已擷取的事件仍列入報告。保留標記即可在 agent 重啟後繼續停用，移除標記允許新的擷取。外部服務監控也可由受信任的管理程序依延遲或吞吐量告警建立標記。

每個 application 可設定 `max_target_cpu_percent`（正整數，預設 95）。100 代表使用一個完整的 CPU 核心，多執行緒目標可設定更高的值，例如 400 代表四個核心。上限須小於 100 乘以主機設定的 CPU 數，否則永遠不會觸發，政策載入會拒絕。進行擷取時，agent 比較目標程序全部執行緒的 CPU 時間與經過時間。連續兩個至少 250 ms 的觀測區間超過上限時，agent 以 `performance_limit` 停止該 PID 的所有擷取，並拒絕後續擷取。停止前已進入環狀緩衝區的事件仍會經同一遮罩流程列入報告，原因維持 `performance_limit`。管理員評估工作負載並於必要時調整上限後，重啟 agent 即可解除該 PID 的鎖定。此上限衡量目標的總 CPU 使用率；探針造成的額外負擔和相對基線的延遲變化需要另外量測。執行 `tests/protection/run.sh` 可在 Linux 6.6 x86-64 fixture 上驗證停用及復原。
