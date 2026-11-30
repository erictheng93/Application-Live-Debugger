#!/bin/sh
# Run the exec/restart tests against the same release fixture used for capture.
set -eu
cd "$(dirname "$0")/../.."
target=x86_64-unknown-linux-musl
out=target/acceptance/identity
mkdir -p "$out"
cargo build --locked --release --target "$target" --bin ald-fixture
cargo test --locked --release --target "$target" --test target_identity --no-run \
    --message-format=json > "$out/build.jsonl"
test_bin=$(jq -sr 'map(select(.reason == "compiler-artifact" and .target.name == "target_identity" and .executable != null)) | if length==1 then .[0].executable else error("missing or ambiguous test executable") end' "$out/build.jsonl")
cp "$test_bin" "$out/target_identity"
cp "target/$target/release/ald-fixture" "$out/"
echo 'ALD_TEST_FIXTURE=./ald-fixture ./target_identity --ignored --nocapture --test-threads=1' > "$out/run"
tests/runner/run.sh "$out"
