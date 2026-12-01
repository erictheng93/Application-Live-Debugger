#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
target=x86_64-unknown-linux-musl
cargo build --locked --release --target "$target" --bins
probe/build-ebpf.sh
payload=target/acceptance/session
mkdir -p "$payload"
for name in ald-agent ald-mcp ald ald-artifact; do
    cp "target/$target/release/$name" "$payload/$name"
    "$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-strip" --strip-debug "$payload/$name"
done
cp probe/target/bpfel-unknown-none/release/ald-ebpf tests/session_e2e.py tests/acceptance/live.py "$payload/"
tests/acceptance/build-fixture.sh fixtures/synchronous.rs "$payload/ald-fixture" 3 abort
tests/acceptance/build-fixture.sh fixtures/types.rs "$payload/ald-types" 3 unwind
echo 'python3 -u session_e2e.py' > "$payload/run"
ALD_DIRECT_SUITE=session ALD_TIMEOUT="${ALD_TIMEOUT:-900}" tests/runner/run.sh "$payload"
