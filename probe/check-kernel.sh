#!/bin/sh
set -eu
cd "$(dirname "$0")"
./build-ebpf.sh
cargo build --locked --release --target x86_64-unknown-linux-musl --package ald-probe --example acceptance --example unwind_return
payload=$(mktemp -d)
trap 'rm -r "$payload"' EXIT
# panic=unwind static-pie musl target (LLVM libunwind) for the unwind-through-uretprobe evidence.
rustc --edition=2024 --target x86_64-unknown-linux-musl -C linker=rust-lld \
    -C opt-level=2 -C debuginfo=1 -C panic=unwind unwind_target.rs -o "$payload/unwind-target"
cp target/bpfel-unknown-none/release/ald-ebpf target/x86_64-unknown-linux-musl/release/examples/acceptance \
    target/x86_64-unknown-linux-musl/release/examples/unwind_return "$payload"
echo './acceptance && ./unwind_return ./unwind-target' > "$payload/run"
../tests/runner/run.sh "$payload"
