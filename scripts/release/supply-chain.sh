#!/bin/sh
# Scan both resolved dependency graphs and retain their evidence in target/.
set -eu
repo=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$repo"
out=target/release-evidence/supply-chain
mkdir -p "$out"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for workspace in runtime probe; do
    case "$workspace" in runtime) dir=. ;; probe) dir=probe ;; esac
    cargo fetch --manifest-path "$dir/Cargo.toml" --locked
    cargo audit --file "$dir/Cargo.lock" --json > "$out/$workspace-rustsec.json"
    cargo deny --manifest-path "$dir/Cargo.toml" --locked \
        --config "$repo/scripts/release/deny.toml" check --show-stats licenses sources > "$out/$workspace-licenses.log" 2>&1 || {
        cat "$out/$workspace-licenses.log" >&2
        exit 1
    }
done
# cargo-cyclonedx writes beside manifests. Work in a snapshot so reports and
# Cargo's metadata resolution cannot modify the checkout or either lockfile.
tar --exclude=target --exclude=.git -cf "$tmp/src.tar" Cargo.toml Cargo.lock \
    rust-toolchain.toml .cargo fixtures src probe tests
mkdir "$tmp/src"
tar -xf "$tmp/src.tar" -C "$tmp/src"
(
    cd "$tmp/src"
    export CARGO_NET_OFFLINE=true
    cargo cyclonedx --manifest-path Cargo.toml --format json --all --target x86_64-unknown-linux-musl --spec-version 1.6
    cargo cyclonedx --manifest-path probe/Cargo.toml --format json --all --target bpfel-unknown-none --spec-version 1.6
)
cmp Cargo.lock "$tmp/src/Cargo.lock"
cmp probe/Cargo.lock "$tmp/src/probe/Cargo.lock"
for manifest in Cargo.toml probe/ebpf/Cargo.toml; do
    dir=$(dirname "$manifest")
    # The generator names files after package.name (e.g. ald-ebpf.cdx.json).
    cp "$tmp/src/$dir/"*.cdx.json "$out/"
done
