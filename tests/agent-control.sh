#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
target=x86_64-unknown-linux-musl
out=target/acceptance/agent-control
mkdir -p "$out"
cargo build --locked --release --target "$target" --bin ald --bin ald-agent --bin ald-artifact
probe/build-ebpf.sh
for app in ald ald-agent ald-artifact; do cp "target/$target/release/$app" "$out"; done
cp probe/target/bpfel-unknown-none/release/ald-ebpf tests/agent-control.py tests/acceptance/live.py "$out/"
tests/acceptance/build-fixture.sh fixtures/synchronous.rs "$out/ald-fixture" 3 abort
echo 'python3 -u agent-control.py' > "$out/run"
tests/runner/run.sh "$out"
