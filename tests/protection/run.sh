#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
target=x86_64-unknown-linux-musl
out=target/acceptance/protection
mkdir -p "$out"
cargo build --locked --target "$target" --release --bin ald --bin ald-agent --bin ald-artifact
probe/build-ebpf.sh
tests/acceptance/build-fixture.sh tests/protection/fixture.rs "$out/protection-fixture" 2 unwind
for bin in ald ald-agent ald-artifact; do cp "target/$target/release/$bin" "$out/"; done
cp probe/target/bpfel-unknown-none/release/ald-ebpf tests/acceptance/live.py tests/protection/live_protection.py "$out/"
echo 'python3 -u live_protection.py' > "$out/run"
tests/runner/run.sh "$out"
