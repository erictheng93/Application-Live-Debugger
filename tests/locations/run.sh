#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
tests/locations/build.sh
target=x86_64-unknown-linux-musl
cargo build --locked --release --target "$target" --bin ald-agent --bin ald --bin ald-artifact
probe/build-ebpf.sh
out=target/acceptance/locations
strip="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-strip"
for name in ald-agent ald ald-artifact; do
    cp "target/$target/release/$name" "$out/$name"
    "$strip" --strip-debug "$out/$name"
done
cp probe/target/bpfel-unknown-none/release/ald-ebpf tests/acceptance/live.py tests/locations/live_locations.py "$out/"
echo 'python3 -u live_locations.py' > "$out/run"
tests/runner/run.sh "$out"
