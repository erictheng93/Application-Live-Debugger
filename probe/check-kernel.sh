#!/bin/sh
set -eu
cd "$(dirname "$0")"
./build-ebpf.sh
cargo build --locked --release --target x86_64-unknown-linux-musl --package ald-probe --example acceptance
payload=$(mktemp -d)
trap 'rm -r "$payload"' EXIT
cp target/bpfel-unknown-none/release/ald-ebpf target/x86_64-unknown-linux-musl/release/examples/acceptance "$payload"
echo './acceptance' > "$payload/run"
../tests/runner/run.sh "$payload"
