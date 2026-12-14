# 診斷服務操作手冊

## 啟動診斷服務

使用 `cargo build --locked --release --target x86_64-unknown-linux-musl --bins` 建置執行檔，以 `probe/build-ebpf.sh` 產生 `probe/target/bpfel-unknown-none/release/ald-ebpf`。以下服務端步驟在受支援的 Linux 主機執行。

1. 管理員以 `ald-artifact APPROVED_ELF` 取得受核准檔案的 Build ID 和 SHA-256。從可信任的程序管理器確認目標 PID、UID、開機識別碼與啟動時間。開機識別碼位於 `/proc/sys/kernel/random/boot_id`，啟動時間是 `/proc/PID/stat` 的第 22 欄。
2. 建立 root 擁有的政策檔與執行目錄。將以下範例的識別值替換為當次核准紀錄。`actor_uid` 指操作 CLI/MCP 的使用者，`uid` 指應用程序。`approval.gid`（選填）是應用程序必須具有的 GID：設定時，程序的 real、effective、saved 與 filesystem GID 都必須等於此值；省略時四者必須彼此相同，因此僅以 UID 核准的政策不會涵蓋經 set-group-ID 提權的程序。
3. 以管理員身分執行 `ald-agent /etc/ald/policy.json /opt/ald/ald-ebpf /run/ald`。讓獲授權的使用者可穿越執行目錄。Socket 使用對端 UID 驗證身分。

政策檔（上限 1 MiB）與 BPF 物件（上限 8 MiB）須為一般檔案。這兩個檔案、執行目錄及三條路徑上的各層目錄均須由 root 擁有，且不可使用符號連結。群組與其他使用者均不可有寫入權限，只有設了 sticky bit 的上層目錄例外；此例外不適用於最終檔案或執行目錄。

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

建置端須提供核准函式的完整名稱與連結時入口 PC。上例的 104416 僅適用於產生該位址的 fixture。由可信任建置流程確認涉及的編譯單元停用函式合併、連結器停用 ICF，並為最終 ELF 的 SHA-256 產生 `build_evidence`。管理員從該流程取得並核准紀錄。缺少證據、同址有多個函式符號或無法核對唯一名稱時，擷取回覆 `ambiguous_symbol`。若提供的 `build_evidence.sha256` 與 ELF 的 SHA-256 不符，回覆 `build_mismatch`。離線 `ald-artifact ELF FUNCTION VARIABLE` 從 `ELF.ald-build.json` 讀取同格式的建置紀錄。

### 分離式 DWARF（FR-113）

若部署時會 strip，請在同一次可信任建置中保留原始 ELF，先匯出一份完整、未壓縮的符號檔。以下以驗收 fixture 為例，證據產生腳本需要 Rust 的 `llvm-tools`。

```sh
objcopy --only-keep-debug ald-fixture fixture.debug
objcopy --strip-all ald-fixture deployed
tests/acceptance/build-evidence.sh ald-fixture 'fixture_quantity ald_fixture::calculate_total' deployed
ald-artifact --identity deployed
sha256sum fixture.debug
install -D -o root -g root -m 0644 fixture.debug /var/lib/ald/symbols/fixture.debug
```

將 `--identity` 輸出填入 `approval.artifact`，將 `deployed.ald-build.json` 填入 `approval.build_evidence`。腳本核對 strip 前後的 Build-ID、可執行區段位址與內容，從原檔取得唯一入口及函式長度（`function_sizes`，單位為位元組），摘要則綁定部署檔。完整 strip 後若缺少唯一入口與範圍，解析回覆 `ambiguous_symbol`。無法獨立驗證返回點時回覆 `unsupported_return_flow`。

在同一個 `approval` 物件加入以下欄位，將占位文字換成符號檔的 64 位十六進位摘要。路徑須為絕對路徑，禁止符號連結，檔案限 root 擁有且群組與其他人不可寫。格式錯誤會以 `invalid_policy` 拒絕政策。

```json
"debug_file": {"path": "/var/lib/ald/symbols/fixture.debug", "sha256": "<fixture.debug 的 SHA-256>"}
```

註冊時 Agent 固定快照，在隔離程序核對摘要、Build-ID 與可執行區段配置。更換檔案須更新核准並重新註冊。即使目標內嵌 DWARF，指定後也只用符號檔解析，驗證失敗即拒絕。探針仍掛在部署檔。省略時只用內嵌 DWARF，不探索 debuglink、系統目錄或 debuginfod。CLI 與 MCP 沿用原操作，不能覆寫路徑或摘要。稽核的註冊、掛載與停止紀錄以 `sha256` 和 `debug_sha256` 分別記錄部署檔和符號檔摘要，不記符號檔路徑。

檔案缺失回覆 `read_failed`，路徑不受信任回覆 `unauthorized`，配對或摘要不符回覆 `build_mismatch`。缺少 DWARF 回覆 `no_debug_info`，畸形資料回覆 `malformed_dwarf`。不支援 split DWARF（骨架、`.dwo`、`.dwp`）或壓縮除錯區段，均回覆 `unsupported_debug_format`。

**記憶體預算**　每個已註冊的 application 都會在 Agent 中常駐一份部署檔快照。指定分離式符號檔時，Agent 也會保留符號檔快照，每個 application 的最壞情況估算由 256 MiB 增至約 768 MiB。若註冊滿 32 個 application，全部使用分離式符號檔時估計最多約 24 GiB，全部使用內嵌 DWARF 時則為 8 GiB。

**解析限制**　部署檔與符號檔的單檔上限各為 256 MiB，但隔離程序的 512 MiB 位址空間還須容納程序本身與解析資料。兩檔合計超過約 400 MiB 時就可能回覆 `resolver_limit`，實際可用額度依解析需求而異。超過解析時間預算也會回覆 `resolver_limit`。

執行 `tests/separate-dwarf.sh` 可在 Linux 6.6 客體重跑驗收。

### 查詢可用變數（FR-112）

執行 `ald fields` 或呼叫無參數的 MCP 工具 `list_approved_fields`。`applications` 陣列只列出政策中 `actor_uid` 符合 socket 對端 UID 的項目。各項包含 `application_id`、`registered`、`adapter_version`（政策省略時為 `null`），以及各核准欄位的 `function`、`variable`、`location`。

選取一筆欄位，加入所屬的 `application_id`，即可將該 JSON 交給 `ald resolve` 的標準輸入或 MCP 的 `resolve_variable`。兩者共用解析結果。已註冊目標的未核准欄位回覆 `unauthorized`。已獲准但尚未註冊的目標回覆 `unregistered_target`，可用 `ald register APPLICATION` 註冊後重試。列出與解析均不建立 session，也不消耗探針配額。

### 成員路徑、回傳值與內建探針

每筆 `fields` 授權對應一個 application、函式、位置與完整的變數路徑。`variable` 可用點號指定成員，例如 `order.customer.id`。含根變數最多四段，各段皆須非空；核准此路徑僅授權讀取最後的 `id`。

內建探針需要在目標 application 設定 `"adapter_version": 1`，並核准對應 marker 的 `measurement` 入口欄位。例如在已埋點的 `orders` 應用，將以下物件加入 `fields`：

```json
{"application_id":"orders","function":"ald_http_v1","variable":"measurement","location":{"kind":"function_entry"}}
```

用 `ald probes` 查詢各 marker 的符號，核對建置證據後可用 `ald builtin orders http` 啟動已註冊目標的探針。政策省略 `adapter_version` 時，內建探針請求回覆 `version_mismatch`；政策明列不支援的版本則在載入時回覆 `invalid_policy`。[埋點與 ABI 核對](../trace/README.md)

擷取同步回傳值與耗時（FR-107）時，在同一筆欄位設定 `"variable": "$return"` 與 `"location": {"kind": "function_return"}`。探針使用入口與返回指令的一般 uprobe。正常返回以同一執行緒、同一呼叫框架的入口時間配對 RAX；panic 展開略過該框架的返回點。可驗證的 panic=unwind 函式也可擷取。分支跳回入口時回覆 `unsupported_return_flow`。尾呼叫或無法證明完整返回路徑時會在掛載前拒絕。

## 取樣與 session 回覆

預設取樣率為 1%。管理員可於 application 設定 `sample_percent`（百分比數字，範圍 0.01 至 100，最小刻度 0.01，例如高頻函式設 `0.3`，fixture 測試設 `100`）；超出範圍或不是 0.01 的倍數時拒絕整份政策。調低取樣不需額外核准，其他限額不變（PRD §7.1）。

同一 UID 可取得自己的 session。到期、額度耗盡或取消都會觸發卸載。結果包含 application、函式、型別、位置、狀態、時間及 drop 計數。`captured` 只計算狀態為 captured 的事件，`not_captured` 依 `read_failed`、`redacted`、`truncated`、`unmatched_return` 分別計數，即使為零也會列出。`invalid_marker`、`invalid_utf8`、`null_pointer`、`address_overflow`、`cycle` 則只在該狀態至少發生一次時出現。`no_hits` 表示到期時沒有事件、drop 或已知不符合的命中。若只有不符合的命中，到期原因為 `ttl`，次數見 `condition_unmatched`。

每個 session 的 `max_events` 最多 100（§7.1）。同一程序共有 5 個探針配額，入口或行擷取各佔 1 個，返回擷取固定佔 2 個，超出時回覆 `quota_exceeded`。

錯誤碼及 session 狀態的完整清單定義於 `src/protocol.rs` 的 `ERROR_CODES` 與 `SESSION_STATES`。對外回覆時，未列入 `ERROR_CODES` 的原因會轉為 `agent_failed`。Agent 處理命令失敗時，原始原因依操作人與操作彙計在 `denials.jsonl` 的 `result` 欄位。掛載失敗與 session 結束的操作紀錄也會在 `audit.jsonl` 保留原始 `reason`。Socket 回覆格式為 `{"version":1,"response":{...}}`，任一端收到其他版本即回覆 `version_mismatch`。MCP 工具的 agent 錯誤以 `isError: true` 的結構化結果 `{"status":"error","error":CODE}` 回傳。

## 欄位政策與遮罩

`approval_ref`（選填，英數與 `-_.:$`，最多 128 字元）是管理員核准紀錄的編號，記在 `audit.jsonl` 掛載與結束（含取消）紀錄的 `detail.approval.approval_ref` 欄位。

### 政策載入失敗

Agent 在啟動時驗證整份政策，任一項不符即回覆 `invalid_policy`。請依序核對：

- **結構與數量**：JSON 必須符合政策結構，未知欄位會被拒絕。`version` 須為 1，最多 32 個 application，全份政策的 `application_id` 須唯一。每個 application 最多 128 筆 `fields`，每筆的 `application_id` 必須與所屬 application 一致。
- **識別值**：`policy_id`、`application_id`、`function`、`variable` 與選填的 `approval_ref` 均須為 1–128 個 ASCII 英數字或 `-_.:$`。另須核對成員路徑、取樣率、CPU 上限與 adapter 版本。
- **敏感名稱**：函式或變數名稱命中下表任一規則時，stderr 會列出 `sensitive_field: 函式.變數`。比對忽略 ASCII 大小寫。完整單字以非 ASCII 英文字母、小寫接大寫，以及縮寫接下一個單字的邊界切分，例如 `HTTPSession` 會拆成 `HTTP` 與 `Session`。

| 比對方式 | 拒絕的字詞 |
| --- | --- |
| 名稱中任何位置出現 | `password`、`passwd`、`passphrase`、`secret`、`credential`、`token`、`apikey`、`privkey`、`cookie`、`authoriz`、`authent`、`cardnumber`、`creditcard`、`mnemonic` |
| 切分後的完整單字 | `pass`、`pwd`、`pin`、`cvv`、`cvc`、`ssn`、`card`、`pan`、`iban`、`auth`、`session`、`sid`、`key`、`keys`、`private`、`otp`、`jwt`、`bearer`、`salt`、`seed`、`nonce`、`signature`、`cert`、`dob` |

### 公開字串

C 字串與 Rust `String`、`&str` 共用 application 的 `public_strings`。例如要允許 `calculate_total` 入口的 `state` 顯示兩個公開值，可設定：

```json
{
  "public_strings": [{"function":"calculate_total","variable":"state","location":{"kind":"function_entry"},"literals":["ready","pending"]}]
}
```

載入時，每項授權的函式、變數完整路徑及位置必須恰好對應一筆 `fields`，同一欄位的字串授權須唯一，每項最多 32 個字面值。舊版以變數名稱為鍵的物件格式會被拒絕。

擷取時，只有與清單完全相符且符合公開標籤規則的值才會顯示。標籤須為 1–32 個 ASCII 字元，以小寫字母開頭，其餘僅允許小寫字母、底線或連字號。任何位置含 `secret`、`password`、`credential`、`token`、`private`、`sk-` 或 `ghp_` 都會遮罩。即使已列入清單，不符合標籤規則的有效字串仍回報 `redacted`。

## 稽核檔與配額

快照在程序記憶體中保留至 session 結束後約 60 秒。掛載前會先將核准資料寫入執行目錄的 `audit.jsonl` 並同步至磁碟。取消會先卸載，再確認稽核寫入結果。操作紀錄滿 4 MiB 時封存為 `audit.previous.jsonl`。封存檔仍在且目前檔案進入最後 512 KiB 時，新的註冊與掛載會回覆 `audit_failed`，剩餘空間保留給結束紀錄。

封存檔仍在時，目前檔案扣除兩份 512 KiB 保留後，由政策中的 actor 均分。每次核准掛載另預扣 4 KiB 給結束紀錄。額度用盡的 actor 再註冊或掛載會回覆 `quota_exceeded`，其他 actor 的額度不受影響，結束紀錄照常寫入。Agent 重啟時依目前檔案重新計算各 actor 用量。管理員應定期將封存檔移至受控儲存以恢復接收。政策拒絕另依使用者、操作和原因計數，每秒彙寫至 `denials.jsonl`，上限為目前及上一個各 4 MiB 的檔案。程序異常終止時，尚在記憶體中的拒絕計數可能遺失。

## 管理員停用與效能保護

管理員可執行 `touch /run/ald/capture.disabled`（自訂執行目錄時替換路徑）。Agent 拒絕新的擷取；進行中的 session 每約 250 ms 檢查停用狀態，即使沒有命中也會卸載。使用 `ald status SESSION_ID` 確認 `emergency_disabled` 及 `probe_detached: true`。卸載前已擷取的事件仍列入報告。保留標記即可在 agent 重啟後繼續停用，移除標記允許新的擷取。外部服務監控也可由受信任的管理程序依延遲或吞吐量告警建立標記。

每個 application 可設定 `max_target_cpu_percent`（正整數，預設 95）。100 代表使用一個完整的 CPU 核心，多執行緒目標可設定更高的值，例如 400 代表四個核心。上限須小於 100 乘以主機設定的 CPU 數，否則永遠不會觸發，政策載入會拒絕。進行擷取時，agent 比較目標程序全部執行緒的 CPU 時間與經過時間。連續兩個至少 250 ms 的觀測區間超過上限時，agent 以 `performance_limit` 停止該 PID 的所有擷取，並拒絕後續擷取。停止前已進入環狀緩衝區的事件仍會經同一遮罩流程列入報告，原因維持 `performance_limit`。管理員評估工作負載並於必要時調整上限後，重啟 agent 即可解除該 PID 的鎖定。此上限衡量目標的總 CPU 使用率；探針造成的額外負擔和相對基線的延遲變化需要另外量測。執行 `tests/protection/run.sh` 可在 Linux 6.6 x86-64 fixture 上驗證停用及復原。

## Agent 異常終止與復原

Agent 發生 panic、持續觀測到尚未結束的擷取執行緒至少 3 秒未更新輪詢進度，或與 watchdog 失聯時，會中止整個程序。輪詢停滯與探針沒有命中是兩件事，正常等待事件的 session 仍會輪詢。若 agent 本身失去回應，獨立的 watchdog 也可終止它。

程序結束後，核心會隨檔案描述元關閉而釋放探針。請由服務管理器重新啟動 `ald-agent`，並查看 stderr 的 `agent_failed` 原因。先前的 session 與記憶體快照無法恢復；重新執行 `ald register APPLICATION` 後，依核准政策建立新的 session。

## FR-210 條件式觸發

先以 `ald resolve` 驗證型別與範圍，再將相同 JSON 傳給 `ald inspect`。MCP 的 `resolve_variable`、`inspect_variable` 接受相同格式。

```json
{"application_id":"fixture","function":"fixture_quantity","location":{"kind":"function_entry"},"variable":"sequence","condition":{"op":">=","value":42}}
```

限函式入口或原始碼行的單一已核准欄位，含成員路徑。可用 `==`、`!=`、`<`、`<=`、`>`、`>=`。整數須在 DWARF 型別範圍內，布林限 JSON 的 `false`、`true`，前者較小。回傳值、字串、Vec、內建探針、HTTP 控制面與 Dashboard 不支援。常數會記入 audit.jsonl 的掛載計畫與 session 狀態，請勿填入機密。

有條件時每次有效命中都會讀值。不符合只增加 `ald status` 的 `condition_unmatched`，不占額度或計入 dropped。符合或讀取失敗時才依政策取樣，抽中才消耗事件額度。一般讀取失敗列在 `not_captured.read_failed`。成員路徑仍保留 `null_pointer`、`cycle`、`address_overflow` 各自的計數。省略條件時先取樣，未抽中即返回。降低取樣率仍須負擔條件讀取成本。
