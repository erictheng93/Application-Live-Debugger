#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
target=x86_64-unknown-linux-musl
payload=target/acceptance/phase2-control
mkdir -p "$payload/dashboard"
. tests/phase2/musl-cc.sh
cargo build --manifest-path control-plane/Cargo.toml --locked --release --target "$target"
cargo build --locked --release --target "$target" --bin ald-agent --bin ald --bin ald-artifact
probe/build-ebpf.sh
strip="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-strip"
for name in ald-agent ald ald-artifact; do
    cp "target/$target/release/$name" "$payload/"
    "$strip" --strip-debug "$payload/$name"
done
cp "control-plane/target/$target/release/ald-control-plane" "$payload/"
"$strip" --strip-debug "$payload/ald-control-plane"
cp probe/target/bpfel-unknown-none/release/ald-ebpf fixtures/synchronous.rs tests/phase2/control_live.py tests/acceptance/live.py "$payload/"
cp dashboard/index.html dashboard/app.js dashboard/style.css "$payload/dashboard/"
tests/acceptance/build-fixture.sh fixtures/synchronous.rs "$payload/ald-fixture" 3 abort
python3 tests/phase2/control_live.py --prepare "$payload"
trap 'rm -f "$payload/access-token"' EXIT
cat > "$payload/run" <<'GUEST'
ip link set lo up
python3 -u control_live.py
GUEST
ALD_TIMEOUT="${ALD_TIMEOUT:-600}" tests/runner/run.sh "$payload"
