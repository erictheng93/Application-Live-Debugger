#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
payload=target/acceptance/members
target=x86_64-unknown-linux-musl
mkdir -p "$payload"
for opt in 0 1 2 3; do
    ALD_FIXTURE_FUNCTIONS=observe_order tests/acceptance/build-fixture.sh fixtures/members.rs "$payload/member-$opt" "$opt" abort
done
cargo build --release --locked --target "$target" --bin ald --bin ald-agent --bin ald-artifact --bin ald-mcp
probe/build-ebpf.sh
cp "target/$target/release/ald" "target/$target/release/ald-agent" "target/$target/release/ald-artifact" \
    "target/$target/release/ald-mcp" tests/session_e2e.py probe/target/bpfel-unknown-none/release/ald-ebpf tests/acceptance/live.py tests/members/live_members.py "$payload/"
strip="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-strip"
"$strip" --strip-debug "$payload/ald-agent"
echo 'python3 -u live_members.py' > "$payload/run"
ALD_TIMEOUT=600 tests/runner/run.sh "$payload"
