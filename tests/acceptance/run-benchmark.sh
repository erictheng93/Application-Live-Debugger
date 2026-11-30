#!/bin/sh
set -eu
repo=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$repo"
suite=${1:-benchmark}
case "$suite" in benchmark|trap_floor|stress|link_inspection) ;; *) echo "usage: run-benchmark.sh [benchmark|trap_floor|stress|link_inspection]" >&2; exit 2 ;; esac
target=x86_64-unknown-linux-musl
out=target/acceptance/$suite
mkdir -p "$out"
cargo build --locked --release --target "$target" --bin ald-agent --bin ald --bin ald-artifact
probe/build-ebpf.sh
for bin in ald ald-agent ald-artifact; do cp "target/$target/release/$bin" "$out/"; done
cp probe/target/bpfel-unknown-none/release/ald-ebpf tests/acceptance/live.py tests/acceptance/benchmark.py tests/acceptance/trap_floor.py tests/acceptance/stress.py tests/acceptance/link_inspection.py "$out/"
tests/acceptance/build-fixture.sh fixtures/synchronous.rs "$out/ald-fixture" 3 abort
{ rustc -vV; rustc +nightly-2026-09-28 -vV; } > "$out/toolchain.txt"
echo "ALD_WARMUP_SECONDS=${ALD_WARMUP_SECONDS:-10} python3 -u $suite.py" > "$out/run"
ALD_TIMEOUT="${ALD_TIMEOUT:-2400}" tests/runner/run.sh "$out"
