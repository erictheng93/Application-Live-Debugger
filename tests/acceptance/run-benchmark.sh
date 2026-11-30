#!/bin/sh
set -eu
repo=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$repo"
suite=${1:-benchmark}
case "$suite" in benchmark|trap_floor|stress|link_inspection) ;; *) echo "usage: run-benchmark.sh [benchmark|trap_floor|stress|link_inspection]" >&2; exit 2 ;; esac
mode=${ALD_PERFORMANCE_MODE:-release}
case "$mode" in hosted|release) ;; *) echo "invalid performance mode" >&2; exit 2 ;; esac
case "${ALD_WARMUP_SECONDS:-10}" in *[!0-9]*|"") echo "invalid warmup" >&2; exit 2 ;; esac
target=x86_64-unknown-linux-musl
out=target/acceptance/$suite
mkdir -p "$out"
if [ "${ALD_RUNNER_MODE:-qemu}:$suite:$mode" = direct:trap_floor:hosted ]; then
    cargo build --locked --release --target "$target" --bin ald-artifact
else
    cargo build --locked --release --target "$target" --bin ald-agent --bin ald --bin ald-artifact
    probe/build-ebpf.sh
    cp "target/$target/release/ald-agent" "target/$target/release/ald" probe/target/bpfel-unknown-none/release/ald-ebpf "$out/"
fi
cp "target/$target/release/ald-artifact" tests/acceptance/live.py tests/acceptance/benchmark.py tests/acceptance/trap_floor.py tests/acceptance/stress.py tests/acceptance/link_inspection.py "$out/"
mkdir -p "$out/fixtures"
cp fixtures/synchronous.rs "$out/fixtures/"
tests/acceptance/build-fixture.sh fixtures/synchronous.rs "$out/ald-fixture" 3 abort
{ rustc -vV; rustc +nightly-2026-09-28 -vV; } > "$out/toolchain.txt"
# A serial write of a 29,000-sample record can take seconds on nested QEMU.
# Flush guest RAM after the measured processes have exited, including on test failure.
cat > "$out/run" <<'GUEST'
ALD_LATENCY_FILE=$(mktemp)
export ALD_LATENCY_FILE
# The serial dump itself stalls a nested-QEMU CPU long enough for the soft-lockup detector, whose
# emergency-level report ignores the console log level and landed inside records. Measurement is over here.
trap 'echo 0 > /proc/sys/kernel/watchdog; dmesg -n 1; cat "$ALD_LATENCY_FILE"; dmesg -n 7' EXIT
GUEST
echo "ALD_PERFORMANCE_MODE=$mode ALD_WARMUP_SECONDS=${ALD_WARMUP_SECONDS:-10} python3 -u $suite.py" >> "$out/run"
ALD_DIRECT_SUITE="$suite" ALD_TIMEOUT="${ALD_TIMEOUT:-2400}" tests/runner/run.sh "$out"
