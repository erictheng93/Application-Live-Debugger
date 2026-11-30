#!/bin/sh
# Run after the release build. Verify the bytes built and the bundled SBOMs.
set -eu
repo=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$repo"
out=target/release-evidence
case "${1:-generate}" in
    verify) [ "$#" -eq 1 ] || exit 2; exec shasum -a 256 -c "$out/SHA256SUMS" ;;
    generate) [ "$#" -eq 0 ] || exit 2 ;;
    *) echo 'usage: checksums.sh [verify]' >&2; exit 2 ;;
esac
mkdir -p "$out"
target=x86_64-unknown-linux-musl
{
    rustc -vV
    rustc +nightly-2026-09-28 -vV
    cargo -V
    bpf-linker --version
    printf '%s\n' "host target=$target profile=release" \
        'probe target=bpfel-unknown-none target-cpu=v3 architecture=x86_64' \
        'fixture opt-level=3 debug=2 strip=none'
} > "$out/build-environment.txt"
set -- Cargo.toml Cargo.lock probe/Cargo.toml probe/Cargo.lock probe/common/Cargo.toml \
    probe/host/Cargo.toml probe/ebpf/Cargo.toml rust-toolchain.toml .cargo/config.toml \
    probe/build-ebpf.sh tests/acceptance/build-fixture.sh tests/locations/build.sh tests/locations/run.sh tests/locations/locations.S \
    tests/locations/target.rs "$out/build-environment.txt" "$out"/supply-chain/*.json "$out"/supply-chain/*-licenses.log
# These guest fixtures carry the build evidence used for live attribution.
for fixture in target/acceptance/matrix-live/fixture-3 target/acceptance/session/ald-fixture \
    target/acceptance/session/ald-types target/acceptance/locations/locations-fixture; do
    set -- "$@" "$fixture" "$fixture.ald-build.json"
done
programs=$(cargo metadata --locked --no-deps --format-version 1 | jq -r '.packages[].targets[] | select(.kind | index("bin")) | .name')
for program in $programs; do
    set -- "$@" "target/$target/release/$program"
done
set -- "$@" probe/target/bpfel-unknown-none/release/ald-ebpf
shasum -a 256 "$@" > "$out/SHA256SUMS"
shasum -a 256 -c "$out/SHA256SUMS"
