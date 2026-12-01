#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
payload=target/acceptance/phase2-builtin
mkdir -p "$payload"
cargo build --locked --release --target x86_64-unknown-linux-musl --bin ald-agent --bin ald --bin ald-artifact
probe/build-ebpf.sh
for exe in ald-agent ald ald-artifact; do
    cp "target/x86_64-unknown-linux-musl/release/$exe" "$payload/"
    "$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-strip" --strip-debug "$payload/$exe"
done
export ALD_FIXTURE_FUNCTIONS='ald_http_v1 ald_sql_v1 ald_sync_v1 ald_future_v1 ald_future_terminal_v1'
tests/acceptance/build-fixture.sh tests/phase2/markers.rs "$payload/ald-markers" 2 abort
# Build the retired pre-release descriptor into a real ELF with its own valid evidence.
legacy=$(mktemp -d)
trap 'rm -rf "$legacy"' EXIT
cp trace/src/markers.rs "$legacy/"
sed 's@../../trace/src/markers.rs@markers.rs@' tests/phase2/markers.rs > "$legacy/main.rs"
sed 's/request=63:32/tag=63:56[1..251];request=55:32/' trace/src/marker-schema.txt > "$legacy/marker-schema.txt"
tests/acceptance/build-fixture.sh "$legacy/main.rs" "$payload/ald-markers-other" 2 abort
cp probe/target/bpfel-unknown-none/release/ald-ebpf tests/acceptance/live.py tests/phase2/builtins.py "$payload/"
echo 'python3 -u builtins.py' > "$payload/run"
tests/runner/run.sh "$payload"
