#!/bin/sh
set -eu
cd "$(dirname "$0")"
if ! command -v bpf-linker >/dev/null && test -x ../target/ald-tools/bpf-linker; then
    PATH="$(cd ../target/ald-tools && pwd):$PATH"
    export PATH
fi
export AYA_BPF_TARGET_ARCH=x86_64
export CARGO_TARGET_BPFEL_UNKNOWN_NONE_RUSTFLAGS="-C target-cpu=v3"
cargo +nightly-2026-09-28 build --locked -Z build-std=core --release --target bpfel-unknown-none -p ald-ebpf
