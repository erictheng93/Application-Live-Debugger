# NFR-03 專屬主機量測步驟

本文件說明如何在專屬 Linux 主機完成 NFR-03 正式量測，依據為 [PRD §9.2](../PRD.md) 的已決議事項、[效能驗收說明](../tests/acceptance/README.md)、`tests/runner/run.sh` 與 `tests/acceptance/report.py`。量測完成並通過前，Phase 1 與 Phase 2 維持「功能驗證通過、未發布」。

## 1. 主機條件

`report.py --release` 以 `release_environment` 檢查 benchmark 與 count-only 兩份日誌，任一條件不符即視為參考量測。

| 項目 | 要求 |
|---|---|
| 架構與核心 | 主機本身為 x86-64 Linux `6.6.*`，直接執行，不得再開 QEMU 客體 |
| 硬體 | 專屬 vCPU 或實體機；共用 runner、其他核心與巢狀虛擬化僅供參考 |
| 權限 | root，或可使用 `sudo` |
| 原始碼 | 乾淨 checkout（`git status --porcelain` 無輸出），即待發布提交 |
| 工具 | 固定版本 Rust、`x86_64-unknown-linux-musl` target、`nightly-2026-09-28`、bpf-linker（`probe/build-ebpf.sh` 使用）、`bpftool`、`python3` |
| 負載 | 量測期間主機不執行其他工作 |

以下指令皆在儲存庫根目錄執行。

```sh
mkdir -p target/acceptance
```

## 2. count-only 下限與判定規則

```sh
ALD_RUNNER_MODE=direct ALD_RUNNER_CLASS=dedicated \
  tests/acceptance/run-benchmark.sh trap_floor > target/acceptance/trap_floor.serial.log 2>&1
python3 tests/acceptance/report.py --floor-only target/acceptance/trap_floor.serial.log
```

讀取 `TRAP_SUMMARY` 的每次命中額外 CPU 中位數，套用量測前已鎖定的規則：

- **< 5 µs**：維持提議值，每次命中額外 CPU < 5 µs。
- **≥ 5 µs**：絕對上限改為同機 count-only 中位數的 1.5 倍。

CPU ≤ 5%、P95 ≤ 5%、P99 ≤ 10% 的相對門檻在兩種情況下都不變。

## 3. 校準負載

PRD 要求基線約 100 µs CPU／請求。`tests/acceptance/benchmark.py` 的 `REFERENCE_ITERATIONS = 50_000` 是待校準候選值。

1. 以參考模式跑一次：

   ```sh
   ALD_RUNNER_MODE=direct ALD_RUNNER_CLASS=dedicated ALD_PERFORMANCE_MODE=hosted \
     tests/acceptance/run-benchmark.sh > target/acceptance/calibration.serial.log 2>&1
   ```

2. 只讀 `PAIR` 記錄中的 `baseline_cpu_us_per_hit`。不得參考有探針一側的數值選擇迭代次數。
3. 若明顯偏離 100 µs，依比例調整 `REFERENCE_ITERATIONS`，提交後在乾淨樹上重做第 2 節與本節。
4. 在驗收紀錄寫下最終迭代次數與校準日誌，之後不再變更。

## 4. Phase 1 正式五組配對

```sh
ALD_RUNNER_MODE=direct ALD_RUNNER_CLASS=dedicated ALD_PERFORMANCE_MODE=release \
  tests/acceptance/run-benchmark.sh > target/acceptance/benchmark.serial.log 2>&1
```

流程：暖機（預設 10 秒，以 `ALD_WARMUP_SECONDS` 調整並記錄於 `ENV`）後執行五組配對。每側為 1,000 req/s 的 29 秒視窗。有探針側只掛載一個 session（TTL 30 秒、取樣率 0.25%、上限 100 筆），視窗內不 attach 或 cancel。

逐一檢查 `PAIR` 記錄：

- 實際流量 ≥ 要求的 99%。
- session 於視窗後由 cancel 結束，事件 < 100 筆，drop 為 0。
- 若因事件上限、TTL、drop 或保護機制提前停止，該次量測不足，不得計入。

硬體無法達到 1,000 req/s 時須標註未達，不得宣稱通過。

## 5. 產生發布報告

`report.py --release` 需要三份日誌。最佳化矩陣不支援直接模式，以 QEMU 執行即可；它只需來自同一乾淨提交，報告會以 SHA-256 核對 fixture、agent 與 eBPF 物件一致。

```sh
tests/acceptance/build-matrix.sh live > target/acceptance/matrix.serial.log 2>&1
python3 tests/acceptance/report.py --release \
  target/acceptance/matrix.serial.log \
  target/acceptance/benchmark.serial.log \
  target/acceptance/trap_floor.serial.log \
  target/release-evidence/report
```

指令以非零狀態結束代表未通過。報告列出五組的中位數與最差值、相對增幅、基線 CPU 與絕對差，並由 `LATENCY_RAW` 原始樣本重算百分位數。

## 6. Phase 2 Axum HTTP fixture（2F-2）

```sh
export DATABASE_URL=postgres://...   # 隔離的 fixture 資料庫
ALD_RUNNER_CLASS=dedicated tests/phase2/web-run.sh benchmark > target/acceptance/web-benchmark.serial.log 2>&1
```

腳本自行檢查 Linux x86-64、root、6.6 核心、dedicated 與乾淨原始碼。判定規則沿用第 2 節的結果。

## 7. TTL 強制卸載（分開判定）

```sh
ALD_RUNNER_CLASS=dedicated ALD_RUNNER_MODE=direct tests/session-e2e.sh
```

空載與代表性並行負載各執行一次並保留日誌。確認到期後的命中遭排除、agent 回報卸載、卸載延遲 ≤ 1 秒，且 BPF 物件已回收。

## 8. 存證與紀錄

1. 以 gzip 壓縮各序列日誌放入對應 `evidence/` 目錄，記錄未壓縮串流的 `log_sha256`。
2. 在 [Phase 1 驗收紀錄](phase-1-acceptance.md) 與 [Phase 2 驗收紀錄](phase-2-acceptance.md) 記下提交、主機 CPU 型號、核心版本、採用的判定規則、校準後迭代次數與結果。
3. 全部通過後，再更新 README 的發布狀態。
