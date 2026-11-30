# Phase 1 acceptance checks

Use a checkout with the pinned Rust toolchain, the `x86_64-unknown-linux-musl` target and Docker. Live checks also require the toolchain and linker used by `probe/build-ebpf.sh`. Execute from the repository root.

- `tests/acceptance/build-matrix.sh` builds four x86-64 PIE fixtures with full debug information at optimization levels 0–3. In the Linux 6.6 guest it checks 101 expected outputs per build. GNU objdump, addr2line and the ELF program headers independently check resolved instruction boundaries, file offsets and source lines. The matrix also checks lexical shadowing, duplicate functions, optimized-out variables, unsupported expressions, wrong architecture and byte order. Stripped and malformed inputs must produce the expected error.
- `tests/acceptance/build-matrix.sh live` also runs real function-entry, source-line and return probes against those exact binaries. Each available site must capture all 100 known values, match their order, record zero drops and detach. The output records an explicit rejection for unavailable locations. The release configuration requires every fixture case.
- `tests/acceptance/run-benchmark.sh` measures the Release fixture at 1,000 requests/s, comparing baseline and 1% sampling in five paired runs. Each side comprises six timed five-second windows. Detaching between windows keeps the sample count within each session's 100-event limit. The output records gaps, event budgets, per-process CPU ticks for fixture and agent, sampled peak RSS, P95/P99 latencies, achieved rate and stop reasons. A separate uninterrupted 30-second workload records when a single probe exhausts its budget and brackets actual detach with status observations. A 10,000 requests/s baseline, stress attempt and post-detach recovery follow. Capture the serial stream on the host to retain every latency sample.

- `tests/acceptance/run-benchmark.sh trap_floor` compares five uninstrumented intervals with a kernel count-only uprobe on the exact fixture entry. It checks kernel counts against the issued requests and reports dispatch plus perf counter overhead independently of the BPF capture program.

```sh
mkdir -p target/acceptance
tests/acceptance/build-matrix.sh live > target/acceptance/matrix.serial.log 2>&1
tests/acceptance/run-benchmark.sh > target/acceptance/benchmark.serial.log 2>&1
```

`LATENCY_RAW` records store unsigned 64-bit little-endian nanoseconds with zlib compression and base64 encoding. Timings cover sending one input and reading the verified response. Report any shortfall in requested hit rate, missing active interval, or exceeded threshold. Record the QEMU accelerator alongside CPU measurements. Six sampled windows give 30 seconds of cumulative exposure and include separate attach/detach gaps.

The `evidence/` directory retains gzipped serial logs from the local acceptance run. To regenerate the compact report after rerunning all three checks, run the following command with their captured serial logs.

```sh
python3 tests/acceptance/report.py MATRIX_LOG BENCHMARK_LOG TRAP_FLOOR_LOG tests/acceptance/evidence
```

The report checks that the agent and eBPF object match across matrix and benchmark runs, and that the fixture matches the count-only comparison. It verifies every truth-table value and recomputes percentiles from the raw samples before writing the JSON summary and compressed logs. A stress window can include traffic after a session reaches its event budget. Check its stop reason and verified attachment before interpreting throughput. A failed performance gate remains visible in the report.

The `log_sha256` values identify the uncompressed serial streams. For example, `gzip -dc tests/acceptance/evidence/benchmark.serial.log.gz | shasum -a 256` must match `log_sha256.benchmark`.

## Sustained load and ring backpressure

Run `tests/acceptance/run-benchmark.sh stress` for NFR-04 in the isolated guest. It offers 10,000 verified requests/s during a 30-second baseline, a continuous workload with at least 30 seconds of verified capture windows at 1% sampling, and a 30-second recovery. The driver offers a batch of 20 calls every 2 ms and times each verified response from submission of its batch. Traffic continues through session renewals. Only windows still attached at their last status check count toward exposure. The report separates active time from inter-session gaps, and reports the achieved rate, CPU, latency percentiles, sampled RSS and drops. A separate 100% sampling session pauses the fixture's ring consumer for 250 ms, then checks the target responses, drop accounting, stop reason, detach and resource cleanup.

## Generated parser and validator cases

Build the host tool with `cargo build --locked --release --bin ald-artifact`. Run `python3 tests/parser_properties.py target/release/ald-artifact` to generate three optimized x86-64 ELF/DWARF images. Each run checks the resolved type, width and argument register against the generated Rust source. Pass `--seed N` to replay a run. On Linux, `cargo test --locked generated_scalar_plans -- --nocapture` exercises 4,096 generated operand plans through the production reply validator. Set `ALD_VALIDATOR_SEED` to replay the printed seed. `tests/parser-guard.sh` also exercises the sandboxed worker against the fixed corpus and 64 fresh DWARF mutations. Set `ALD_PARSER_SEED` to reproduce them.

The matrix builds reviewed fixture functions with pinned nightly Rust, function merging disabled, and linker ICF disabled. Each fixture carries a SHA-256-bound site list. The folded O3 control uses the original compiler flags. The live suite verifies rejection for erased and retained aliases, and exercises a caught Rust panic with an active entry probe after the return request is rejected. Only the reviewed abort-mode synchronous function has a return-probe grant.

## PIE/ASLR, language scope and PID scoping

`matrix.py` asserts every fixture is `ET_DYN` (`PIE_STATIC`). `capture_matrix.py` asserts the guest has `randomize_va_space != 0`, loads the O3 fixture three times, requires different load biases, reads the live code bytes at the same file offset through each process's own mapping, and captures correct values in each run (`ASLR_CHECK`).

The fixtures are Rust. `fixture_quantity` is an `extern "C"` function, so it exercises the C calling convention but not a C compiler's DWARF. No C-compiled fixture exists: the runner guest has no C compiler and the host builds use `rust-lld`, so PRD 2.2's explicit C fixture remains open.

`run-benchmark.sh link_inspection` shows the release agent holds exactly one `uprobe_multi` link. Linux 6.6 does not report the link's PID, so scoping is shown behaviourally (`PID_SCOPE_BEHAVIOUR`): a second process running the same executable makes 10 calls and none is captured.

`benchmark.py` sends every requested call in a window (a slow window shows as a lower achieved rate, and under 99% of the offered rate marks the window insufficient). Warm-up length is `ALD_WARMUP_SECONDS` (default 10) and is recorded in `ENV`. After the gated pairs it runs `EXTENDED_PAIR` x5: one uninterrupted 30 s session per side at 250 hits/s with 1% sampling. This is non-gating and deviates from the PRD's 1,000 hits/s because the product's minimum sampling is 1% and a session holds at most 100 events. The NFR-03 / section 7.1 conflict is an open specification decision.
