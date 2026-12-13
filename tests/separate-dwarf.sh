#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
out=target/acceptance/separate-dwarf
target=x86_64-unknown-linux-musl
tools="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin"
mkdir -p "$out"
cargo build --locked --release --target "$target" --bins
probe/build-ebpf.sh
for name in ald-agent ald-mcp ald ald-artifact; do
    "$tools/llvm-objcopy" --strip-debug "target/$target/release/$name" "$out/$name"
done
cp probe/target/bpfel-unknown-none/release/ald-ebpf tests/acceptance/live.py tests/session_e2e.py tests/parser_guard.py tests/separate_dwarf.py "$out/"
elf="$out/ald-fixture"
tests/acceptance/build-fixture.sh fixtures/synchronous.rs "$elf" 3 abort
tests/acceptance/build-fixture.sh fixtures/synchronous.rs "$out/other" 0 abort
"$tools/llvm-objcopy" --only-keep-debug "$elf" "$out/fixture.debug"
tests/acceptance/build-fixture.sh fixtures/synchronous.rs "$out/skeleton" 3 abort -Csplit-debuginfo=unpacked
tests/acceptance/build-fixture.sh fixtures/synchronous.rs "$out/packed" 3 abort -Csplit-debuginfo=packed
for mode in strip-debug strip-all; do
    "$tools/llvm-objcopy" "--$mode" --add-gnu-debuglink="$out/fixture.debug" "$elf" "$out/$mode"
    tests/acceptance/build-evidence.sh "$elf" 'fixture_quantity ald_fixture::calculate_total' "$out/$mode"
done
echo 'python3 -u separate_dwarf.py' > "$out/run"
ALD_TIMEOUT=600 tests/runner/run.sh "$out"
