#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
target=x86_64-unknown-linux-musl
out=target/acceptance/parser
mkdir -p "$out"
cargo build --locked --release --target "$target" --bin ald-agent --bin ald-artifact
cp "target/$target/release/ald-agent" "target/$target/release/ald-artifact" tests/parser_guard.py "$out/"
seed=${ALD_PARSER_SEED:-}
tests/acceptance/build-fixture.sh fixtures/synchronous.rs "$out/ald-fixture" 3 abort
case "$seed" in *[!0-9]*) echo 'ALD_PARSER_SEED must be an unsigned integer' >&2; exit 2 ;; esac
printf 'python3 -u parser_guard.py %s\n' "${seed:+--seed $seed}" > "$out/run"
tests/runner/run.sh "$out"
