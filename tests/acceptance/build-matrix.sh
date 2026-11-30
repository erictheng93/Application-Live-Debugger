#!/bin/sh
# Build each fixture separately so the optimization flag affects only the fixture.
set -eu
repo=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$repo"
target=x86_64-unknown-linux-musl
mode=${1:-offline}
case "$mode" in offline|live) ;; *) echo "usage: build-matrix.sh [offline|live]" >&2; exit 2 ;; esac
payload=target/acceptance/matrix-$mode
mkdir -p "$payload"
cargo build --locked --release --target "$target" --bin ald-artifact
cp "target/$target/release/ald-artifact" tests/fixture_truth.py tests/acceptance/matrix.py "$payload/"
for opt in 0 1 2 3; do
    tests/acceptance/build-fixture.sh fixtures/synchronous.rs "$payload/fixture-$opt" "$opt" abort
done
tests/acceptance/build-fixture.sh tests/acceptance/scope_fixture.rs "$payload/scopes" 3 unwind
# Preserve the original optimizer configuration as a negative control for erased aliases.
rustc --edition=2024 --crate-name ald_scopes --target "$target" -C linker=rust-lld -C link-arg=--build-id=sha1 \
    -C opt-level=3 -C debuginfo=2 tests/acceptance/scope_fixture.rs -o "$payload/scopes-folded"
tests/acceptance/build-fixture.sh tests/acceptance/unwind_fixture.rs "$payload/unwind" 3 unwind
cp tests/acceptance/scope_fixture.rs "$payload/"
{ rustc -vV; rustc +nightly-2026-09-28 -vV; } > "$payload/toolchain.txt"
cp fixtures/synchronous.rs "$payload/"
echo 'python3 -u matrix.py' > "$payload/run"
if [ "$mode" = live ]; then
    cargo build --locked --release --target "$target" --bin ald --bin ald-agent
    probe/build-ebpf.sh
    cp "target/$target/release/ald" "target/$target/release/ald-agent" probe/target/bpfel-unknown-none/release/ald-ebpf \
        tests/acceptance/live.py tests/acceptance/capture_matrix.py "$payload/"
    echo 'python3 -u capture_matrix.py' >> "$payload/run"
fi
ALD_TIMEOUT="${ALD_TIMEOUT:-600}" tests/runner/run.sh "$payload"
