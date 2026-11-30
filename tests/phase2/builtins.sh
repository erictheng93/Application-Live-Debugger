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
python3 - "$payload/ald-markers" <<'PYABI'
from pathlib import Path
import sys
src = Path(sys.argv[1])
data = src.read_bytes()
assert b'ald.fixture/1;' in data
other = src.with_name('ald-markers-other')
other.write_bytes(data.replace(b'ald.fixture/1;', b'ald.fixture/2;'))
other.chmod(0o755)
PYABI
tests/acceptance/build-evidence.sh "$payload/ald-markers-other" "$ALD_FIXTURE_FUNCTIONS"
cp probe/target/bpfel-unknown-none/release/ald-ebpf tests/acceptance/live.py tests/phase2/builtins.py "$payload/"
echo 'python3 -u builtins.py' > "$payload/run"
tests/runner/run.sh "$payload"
