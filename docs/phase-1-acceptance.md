# Phase 1 驗收

本機環境是 Apple Silicon 與 OrbStack。功能驗收在 OrbStack 內以 QEMU 開機的 x86-64 Linux 6.6.142 核心執行。另以獨立的 OrbStack amd64 machine 通過 101 筆 fixture 輸出比對。先前版本的受限解析器在此環境回報 `resolver_unavailable`。其核心 BTF 為 ARM64，`ald-agent --check-kernel` 如預期回報 `unsupported_kernel`。

## 必須完成才能收尾

| # | 項目 | 待辦 | 驗收條件 |
| --- | --- | --- | --- |
| 0a | watchdog 誤殺 | 以 watchdog 持續獲得排程的時間判斷 agent 是否停滯。若 watchdog 自身也曾停頓，重新觀察心跳。 | agent 與 watchdog 同時 SIGSTOP 超過 3 秒後恢復，agent 存活；只停 agent 時仍會被殺，核心物件在 5 秒內回收。 |
| 0b | 壓力後物件檢查 | 在首次掛載前記錄 map、program、link 基線。壓測後核對完整集合與 agent 存活狀態。 | 修正版在連續多輪 CI performance 均輸出 `PERFORMANCE_GATE`；NFR-03 門檻是否通過另行記錄。 |
| 1 | NFR-03 | 先量直接執行的 count-only 成本，再以無探針基線校準約 100 µs／請求的負載。 | 專屬 x86-64 Linux 6.6 五組流量與掛載均足夠，CPU、P95、P99 各在 5%、5%、10% 以內，每命中額外 CPU 低於提議的 5 µs。 |
| 2 | FR-107 | 核對普通返回、panic 展開、遞迴、多返回點與尾呼叫。 | 一萬次展開後仍可取得正確返回值及耗時，無法完整覆蓋出口時清楚拒絕。 |
| 3 | 證據更新 | 依「證據一致性限制」重跑發布候選版本。 | 能從提交、產物雜湊及原始紀錄重現驗收結果。 |
| 4 | chrono 簽核 | 已移除 chrono 與 RUSTSEC-2026-0543 例外。 | 有明確的例外核准或完成相依套件修正。 |

0a 保留 250 ms 心跳與 3 秒停滯門檻。獨立 watchdog 每 500 ms 觀察一次；若兩次觀察相隔超過 1 秒，便從恢復後重新計時。agent 內部檢查 capture worker 的工作也採用相同規則，避免在恢復時先於 worker 執行而自行中止。連續逾時後，watchdog 現會送出確認請求，再等待一個 500 ms 讀取區間。回覆需要 agent 的同一個 Tokio runtime 處理 socket I/O；Linux 回歸測試驗證延遲計時器仍可完成確認。心跳通道讀取錯誤有獨立診斷。[觀察邏輯](../src/agent/watchdog.rs)、[Linux 回歸測試](../tests/session_e2e.py)

`c3030ee` 的 count-only 對照實驗在沒有 capture session 時走到 watchdog 的 SIGKILL 分支。該版會將讀取逾時和其他非中斷讀取錯誤一併處理；該輪沒有記錄宿主暫停或心跳排程延遲。更早的 `agent_unavailable` 也沒有退出診斷，無法追認為同一原因。[count-only 工作紀錄](https://github.com/erictheng93/Application-Live-Debugger/actions/runs/46390111862/job/141750153682)

`71cc54f` 的 KVM 工作重現 0b：相較於壓測前，map ID 44、46、48 及 program ID 22 消失，沒有新增物件，agent 仍在執行。舊基線取在前一輪取消探針之後，可能包含核心仍在非同步回收的物件。修正將基線移到暖機與首次掛載之前，仍要求集合完全相等。count-only 也會檢查 agent 存活。該次 CI 的 verify 通過，performance 在門檻判定前結束。[物件差異與 agent 狀態](https://github.com/erictheng93/Application-Live-Debugger/actions/runs/46393446223/job/141761371277)

本機驗證（OrbStack／QEMU TCG，Linux 6.6.142，基於 `71cc54f` 的工作樹）：兩個程序同停 4 秒後，同一 session 仍為 active；只停 agent 時，3.3458 秒內完成終止及物件回收。最終 benchmark 完成五組配對，`traffic_and_attachment` 與 `reclaimed_objects` 皆為 true，CPU、P95、P99 三項門檻皆為 false，故正常以狀態碼 1 結束。0a 已通過本機共同暫停的回歸。[端到端測試入口](../tests/session-e2e.sh)、[benchmark 入口](../tests/acceptance/run-benchmark.sh)

`cac60e4` 的三輪 CI 均通過 verify。兩輪 performance 在壓測後回收全部物件並輸出門檻，三項相對增幅均超標。另一輪在第 2 組配對出現 `watchdog killed a stalled agent`，agent 以 -9 結束，還未進入壓測。該輪沒有物件差異資料，也無法單從退出訊息判定停滯原因。該次終止與一筆大型 serial 延遲紀錄的輸出時間重疊。新版先將原始延遲寫入客體 RAM，量測結束後一起輸出。實際造成心跳延遲的原因及連續三輪驗收仍待確認。[第一輪](https://github.com/erictheng93/Application-Live-Debugger/actions/runs/46400582073)、[第二輪](https://github.com/erictheng93/Application-Live-Debugger/actions/runs/46400600487)、[第三輪](https://github.com/erictheng93/Application-Live-Debugger/actions/runs/46400606190)

`c3030ee` 的 Linux `verify` 工作全數通過。agent 的 panic 測試檢查 stderr 包含診斷前綴且未洩漏 canary，端到端測試也通過。逐字比對錯誤碼的測試讀取的是 CLI 或 `ald-artifact` 的 stderr。[Linux 驗證工作紀錄](https://github.com/erictheng93/Application-Live-Debugger/actions/runs/46390111862/job/141750153152)

## 六項缺口複核

| 項目 | 判定與修正 |
| --- | --- |
| FR-103 函式歸屬 | O3 對照檔只留下 `unused`。修正同時檢查已知同址符號，以及由可信建置提供、綁定 ELF SHA-256 的函式名稱與入口 PC。缺少可區分來源的證據時，在掛載前回覆 `ambiguous_symbol`。 |
| FR-102／107 返回與展開 | 入口與每個可驗證的近端 ret 都掛一般 uprobe。已在 Linux 6.6.142 的 musl fixture 驗證 panic 展開、正常返回、遞迴配對、多個出口與尾呼叫拒絕。 |
| SEC-07 解析與驗證 | 保留原本的固定反例。每次另產生 64 組 DWARF 變異、36 個具來源真值的函式，以及 4,096 組測試 operand 界限的計畫。各測試印出可重播的 seed。 |
| SEC-08 稽核與控制 | 拒絕計數獨立寫入。操作封存檔保存至管理員移出，空間不足時拒絕新掛載並預留結束紀錄空間。封存檔待移出期間，各 actor 均分掛載額度，單一 actor 用盡只拒絕自己（`quota_exceeded`）。磁碟同步移出共用鎖，取消時先卸載再回報稽核結果。 |
| SEC-06 停用 | 受保護的 `capture.disabled` 會拒絕新掛載並卸載既有探針。目標 CPU 連續兩個觀察區間超過政策上限，會停止該 PID 的擷取，停止前已擷取的事件仍列入報告。上限須低於主機 CPU 數乘以 100。CPU 指標涵蓋整個目標程序，服務延遲告警可由外部監控觸發停用。 |
| NFR-04 壓測 | 原先的三秒測試只涵蓋短暫負載，較低層的核心測試已有獨立的 ring 滿載案例。新增持續送流、額度內更新 session、消費端背壓、恢復與物件回收測試，逐筆核對 fixture 回應。 |

修補版 release agent 的 SHA-256 前綴為 `7c64b4dc`。O0–O3 的 1,300 筆成功擷取（O0 僅返回值 100 筆，O1–O3 各 400 筆）均與 fixture 真值一致且零遺失。固定案例加上本次產生的變異共 87 筆，解析 worker 全部在時限內結束，32 筆回覆明確拒絕。三個 seed 均已印出（解析變異、產生式 ELF/DWARF、validator），可用 `--seed`、`ALD_PARSER_SEED`、`ALD_VALIDATOR_SEED` 重播。[掛載與函式矩陣](../tests/acceptance/evidence/gaps-matrix.serial.log.gz)、[解析器](../tests/acceptance/evidence/gaps-parser.serial.log.gz)、[產生式測試與 seed](../tests/acceptance/evidence/gaps-generated.log.gz)

拒絕查詢檔案輪替後，既有操作紀錄逐位元組相同；操作封存空間受限時，已掛載的 session 仍可取消。管理員停用與持續 CPU 超限的斷言位於 `tests/protection/live_protection.py`；紀錄只印出通過摘要，未逐項列出卸載與拒絕掛載結果。100 次掛載與卸載後 FD、link 和 map 均回到基線。[端到端驗證](../tests/acceptance/evidence/gaps-session.serial.log.gz)、[稽核與取消](../tests/acceptance/evidence/gaps-control.serial.log.gz)、[緊急停用與 CPU 測試](../tests/acceptance/evidence/gaps-protection.serial.log.gz)

NFR-04 在同一個 x86-64 Linux 6.6.142 客體以每秒 10,000 次為目標送流，包含以下三個階段。CPU 為 fixture、agent 與 watchdog 的總使用率，RSS 是兩個程序群組各自的取樣峰值。延遲從一批 20 筆提交到個別回應完成計算。

| 階段 | 送流秒數 | 實際 hits/s | CPU | P95／P99 (ms) | RSS：fixture／agent 群組 (MiB) |
| --- | ---: | ---: | ---: | ---: | ---: |
| 基線 | 30.00 | 9,999.8 | 25.10% | 2.45／4.01 | 0.25／11.03 |
| 擷取與 session 更新 | 94.48 | 9,812.0 | 51.98% | 3.58／8.03 | 0.25／15.26 |
| 卸載後 | 30.00 | 9,999.9 | 20.03% | 1.55／2.59 | 0.25／15.10 |

擷取階段持續送流 94.48 秒，累計 30.19 秒經確認仍掛載。這些掛載區間的回應率保守下界為 7,074 次／秒。正常消費時零遺失；獨立背壓案例擷取 55 筆、遺失 45 筆，目標同期完成 2,440 筆正確回應，agent 回報 `ring_pressure`，卸載後核心物件回到基線。此為多 session 壓測，NFR-03 的單一 session 發布門檻仍待通過。[持續負載與背壓紀錄](../tests/acceptance/evidence/gaps-stress.serial.log.gz)

## 證據一致性限制

- `benchmark`、`floor`、`matrix`、`results.json` 與 `link-inspection` 來自舊版 agent（`0319fe7b`）；`gaps-*` 來自 `7c64b4dc`。兩批證據不是同一組二進位。`control`、`e2e`、`identity`、`locations`、`parser`、`probes` 的紀錄不含任何摘要或 rustc 版本，無法綁定到特定建置。
- 除 `gaps-matrix` 外，其餘紀錄沒有 rustc 版本。新的 `ALD_ENV` 行（核心、CPU、QEMU、加速器、工具鏈、旗標、各檔 SHA-256）只會出現在重新執行之後的紀錄；既有 `results.json` 未重新產生，且 `report.py` 會拒絕沒有 `ALD_ENV` 的舊紀錄。
- 所有紀錄的加速器均為 tcg（QEMU 軟體模擬），沒有原生 x86-64 或 KVM 數據。
- 在不同工作目錄重新建置會得到不同的 agent 雜湊，不能用雜湊前綴跨工作目錄比對。

## PIE、ASLR 與 ABI 範圍

fixture 一律以 PIE 建置。矩陣現在斷言每個 fixture 為 `ET_DYN`、客體 `randomize_va_space` 不為 0，三次載入的基底位址互異，且同一檔案偏移在每個程序中皆指向相同的程式碼位元組並擷取到正確值（`PIE_STATIC`、`ASLR_CHECK`）。fixture 皆為 Rust。`fixture_quantity` 是 `extern "C"` 函式，驗證 C 呼叫慣例，但不是 C 編譯器產生的 DWARF。PRD §2.2 要求的 C 編譯 fixture 尚未建立，runner 客體沒有 C 編譯器。

## 功能與隔離

| PRD | 驗證內容 | 可重跑的證據 |
| --- | --- | --- |
| FR-101、SEC-01 | 核准映像的 Build ID、SHA-256、開機識別碼、PID、啟動時間及執行緒 UID。退出、同一執行檔再次 exec、憑證變更 | `scripts/release/target-identity.sh`、`probe/check-kernel.sh` |
| FR-102、FR-107 | 正常返回與計時、遞迴配對、一萬次 panic 後繼續擷取、100 次掛載與卸載後核對資源。 | `probe/check-kernel.sh`、`tests/acceptance/build-matrix.sh live` |
| FR-103–105、NFR-01 | 以獨立反組譯和行號表核對 ELF offset、PC 與 source line。以已知真值比對 CFI / fbreg、breg、plus_uconst、stack_value 和常數。測試同名函式、遮蔽及變數消失。實際擷取 C/Rust ABI 的入口、返回與 Release 區域變數 | `tests/acceptance/build-matrix.sh live`、`tests/locations/run.sh` |
| FR-106、FR-111、SEC-02–04 | 正負整數、各位寬、布林、核准 C 字串、無效指標、截斷、未核准內容與 canary 在 CLI、MCP、稽核的輸出邊界 | `tests/session-e2e.sh`、`probe/check-kernel.sh` |
| FR-108–110、SEC-05–06、NFR-02 | 版本化有限計畫、每 session 的 kernel tickets、ring drops、每程序五個探針配額、期限、取消、SIGKILL 與 SIGSTOP 清理 | `cargo test --manifest-path probe/Cargo.toml`、`tests/session-e2e.sh` |
| FR-112、SEC-08 | CLI 註冊與解析、MCP stdio 工具及 Unix socket 對端 UID 驗證。解析程序停滯時可查詢與取消，稽核儲存故障時仍會卸載 | `tests/session-e2e.sh`、`tests/agent-control.sh` |
| FR-113 | PR #8 的 CI 驗證內嵌 DWARF 原檔，以及搭配分離式符號檔的 `--strip-debug`、`--strip-all` 部署檔。三種目標各擷取 300 筆，全部符合 fixture 真值。指定符號檔後不退回內嵌 DWARF，18 個拒絕案例均回覆預期錯誤碼。 | `tests/separate-dwarf.sh` |
| SEC-07、NFR-07 | 受限解析程序、格式與運算元負向測試、錯誤回應去除原始輸入、拒絕跨 UID 與任意位址 | `tests/parser-guard.sh`、`cargo test --locked`、`tests/session-e2e.sh` |
| SEC-09、NFR-05–06 | 鎖定工具鏈、主程式與探針各自的 Cargo.lock、RustSec 與授權掃描、CycloneDX SBOM、產物雜湊 | `scripts/release/supply-chain.sh`、`scripts/release/checksums.sh`、`.github/workflows/phase-one.yml` |

此次端到端測試中，30 秒 TTL 後的呼叫未產生事件，30.477 秒時已確認卸載。100 次掛載與卸載後的 FD、link、map 數量回到基準。SIGKILL 回收耗時 0.1244 秒。以 SIGSTOP 模擬 agent 卡住時，獨立 watchdog 在 3.4909 秒內回收。詳見[端到端紀錄](../tests/acceptance/evidence/e2e.serial.log.gz)。

已移除帶入 chrono 的 rmcp 預設 feature，保留 MCP server、macros 與 stdio。Cargo.lock 已無 chrono，deny.toml 已刪除 RUSTSEC-2026-0543 例外。兩個 workspace 均通過 cargo-deny 0.22.2 的 advisories、bans、licenses、sources 檢查。

## 返回探針與展開

本機 QEMU Linux 6.6.142 以 static PIE musl fixture 實測一般 uprobe。遞迴返回依序為 1、2、4、7，一萬次被捕捉的 panic 後仍取得返回值 25 及耗時。產品擷取矩陣在 O0–O3 各核對 100 筆返回值，零遺失；五個 ret 的 fixture 驗證兩個並行返回 session 可擷取全部出口，第三個返回 session 會超出程序配額，尾呼叫回報 `unsupported_tail_call`。這些工作樹結果待發布候選重跑。

下表保留先前 uretprobe 實作的對照。

舊版以 static PIE musl 與動態連結 libgcc_s 的 fixture 對照返回位址被替換後的展開行為。

| 返回探針位置 | panic 來源 | 結果 |
| --- | --- | --- |
| `middle` | `inner` 或 `middle` | SIGABRT，stderr 為 `fatal runtime error: failed to initiate panic, error 5`，panic 呼叫無事件 |
| `inner` | `inner` | 同上 |
| `outer`（含 `catch_unwind`） | `inner` 或 `middle` | 存活並印出 `caught`，返回事件為捕捉後的返回值，之後的正常呼叫值與配對皆正確 |
| `middle` 入口探針（對照） | `inner` 或 `middle` | 存活，事件皆正確 |

舊版的 error 5 是 `_URC_END_OF_STACK`。當時的展開器在返回跳板找不到展開資訊。[舊版展開紀錄](../tests/acceptance/evidence/unwind-return.serial.log.gz)

## 相容性

完整 DWARF、PIE、x86-64 little-endian 為本次測試組合。O1、O2、O3 均有入口、返回與原始碼行的成功案例。O0 的 stack home 在 prologue 寫入前回報 `unavailable`，同一行有多段不連續 PC 則回報 `ambiguous_location`。FR-107 支援可驗證所有 ret 的同步函式，包含 panic=unwind 建置。直接跳出函式回報 `unsupported_tail_call`；間接跳轉及無法證明的返回流程回報 `unsupported_return_flow`。部署時須提供相符的核心 BTF、可用的 uprobe / kprobe PMU，以及所有可能 CPU 上的憑證撤銷監控。政策中函式或變數名稱含敏感字詞（含完整單字 `key`、`session`、`auth`、`card`、`pin` 等）即拒絕整份政策，沒有例外機制，agent 於 stderr 以 `sensitive_field: 函式.變數` 指出該欄位；`cache_key`、`session_id` 這類常見名稱在 Phase 1 無法擷取，例外核准併入 FR-304。Phase 1 的 P1 項目中，`&str`、通用單層 `&T`、更多 CFI 規則及 LTO 組合保留至後續驗證。ARM64、非同步函式與 Web Dashboard 屬後續階段。

## 直接執行的 count-only 對照

獨立分支提交 `c8dc6ec` 在 GitHub-hosted x86-64 直接執行，未開 QEMU。宿主為 Intel Xeon 6975P-C，核心 `7.0.0-1018-aws`，虛擬化類型 `amazon`。Fixture 的額外雜湊迴圈為 0。每組配對兩側各送出 29,000 次呼叫，插樁側的核心計數全部相符。數值由 fixture 程序 CPU ticks 換算，對照只掛核心 perf 計數器。[CI 原始紀錄與 artifact](https://github.com/erictheng93/Application-Live-Debugger/actions/runs/46404676213)

| µs／命中 | 第 1 組 | 第 2 組 | 第 3 組 | 第 4 組 | 第 5 組 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 無探針 CPU | 6.55 | 6.21 | 6.90 | 7.59 | 6.55 |
| 計數器額外 CPU | 5.86 | 5.86 | 6.55 | 5.17 | 4.14 |

額外 CPU 中位數為 5.86 µs／命中，最差 6.55 µs。五組均高於原先估計的 1–3 µs。50,000 次雜湊仍是待校準候選值，擴大每次請求的無探針基線也不會降低這項已量得的絕對成本。正式 NFR-03 判定與發布候選證據仍待決議。

## 先前版本的效能與發布門檻

NFR-03 的 CPU、P95、P99 相對增幅上限依序為 5%、5%、10%。檢查五次配對測量、實際達成的流量與探針活躍區間。NFR-04 另記錄壓測、RSS、丟失事件與卸載後恢復。腳本會在效能驗收失敗時回傳非零狀態。完整數據的重跑方式見[效能驗收說明](../tests/acceptance/README.md)。

此區為舊版 agent 的測量，且 CI 從未執行。同一份 Release agent（SHA-256 前綴 `0319fe7b`）及預編譯探針（`7c31e50d`）在本機的五組配對結果如下。CPU 欄為相對增幅，CPU 計數涵蓋 fixture、agent 與 watchdog。

| 指標 | 五組中位數 | 最差一組 | PRD 上限 |
| --- | ---: | ---: | ---: |
| CPU | +72.71% | +76.64% | +5% |
| P95 延遲 | +16.51% | +26.44% | +5% |
| P99 延遲 | +62.66% | +76.18% | +10% |

上表的舊測量以 1% 取樣、六個 5 秒視窗配對，視窗之間約 3.2 秒未插樁，且不含 attach/cancel 的 CPU；舊紀錄每個視窗只送出 4,996–4,999 筆（迴圈在視窗邊界提前中止），使「流量充足」旗標為偽陰性，暖機僅 2 秒。當時的單一 session 實測在 10.199 秒用完 100 個事件配額，drop 為 0，額度用完後仍執行 19,820 次呼叫。NFR-03 與 §7.1 事件上限的衝突已於 PRD §9.2 決議，量測方法改為下述單一 session。效能門檻仍阻擋 Phase 1 發布。

在相同 fixture 上，僅啟用核心 uprobe 計數的對照實驗（舊紀錄僅 3 組配對，PRD 方法要求至少 5 組）得到 CPU 增幅中位數 72.86%，14,995 次呼叫與核心計數相符。連結檢查（`link-inspection`）只證明發布版持有一條 `uprobe_multi` 連結；Linux 6.6 的 link info 不回報 PID（`reported_pid: null`），故該紀錄不能證明 PID 限定。PID 限定由 attach 呼叫（`UProbeScope::OneProcess`）與探針內的 PID 比對推得；`tests/acceptance/link_inspection.py` 另以同一執行檔的第二個程序做行為測試（`PID_SCOPE_BEHAVIOUR`），本工作目錄已執行一次通過，尚未納入 `evidence/`。這些數據描述本機模擬環境。以每秒 10,000 次為壓測目標，實測無探針約 9,999 次、插樁觀測區間約 9,073 次、卸載後約 9,990 次，檢查時核心物件已回到基準。[實測資料與產物雜湊](../tests/acceptance/evidence/results.json)

目前 benchmark 每側連續量測 29 秒，插樁側只掛一個 TTL 30 秒、0.25% 取樣的 session。五組都必須完成 29,000 次呼叫，取消時仍掛載並有擷取、零遺失。每組紀錄 CPU ticks、原始延遲與額外 CPU µs／命中。GitHub 共用 runner 的門檻超標會提出警告，流量、掛載、存活或物件回收失敗仍會使工作失敗。正式報告要求專屬 Linux 6.6 x86-64 直接執行、乾淨工作樹及相同提交。
