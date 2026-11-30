#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
target=x86_64-unknown-linux-musl
payload=target/acceptance/phase2-web
mkdir -p "$payload"
. tests/phase2/musl-cc.sh
cargo +nightly-2026-09-28 rustc --manifest-path trace/Cargo.toml --release --locked --target "$target" --bin ald-trace -- -Zmerge-functions=disabled -C link-arg=--icf=none
cp "trace/target/$target/release/ald-trace" "$payload/"
tests/acceptance/build-evidence.sh "$payload/ald-trace" 'ald_http_v1 ald_sql_v1 ald_sync_v1 ald_future_v1 ald_future_terminal_v1'
cargo build --locked --release --target "$target" --bin ald-agent --bin ald --bin ald-artifact
probe/build-ebpf.sh
for exe in ald-agent ald ald-artifact; do
    cp "target/$target/release/$exe" "$payload/"
    "$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-strip" --strip-debug "$payload/$exe"
done
cp probe/target/bpfel-unknown-none/release/ald-ebpf tests/acceptance/live.py tests/acceptance/benchmark.py tests/phase2/web_live.py tests/phase2/web_truth.py "$payload/"
rustc -vV > "$payload/toolchain.txt"
case "${1:-functional}" in
    stage) exit 0 ;;
    benchmark)
        test "$(uname -sm)" = "Linux x86_64" && test "$(id -u)" = 0 || { echo "needs isolated Linux x86-64 root" >&2; exit 2; }
        case "$(uname -r)" in 6.6.*) ;; *) echo "release requires Linux 6.6" >&2; exit 2 ;; esac
        test "${ALD_RUNNER_CLASS:-}" = dedicated || { echo "dedicated runner required" >&2; exit 2; }
        test -z "$(git status --porcelain)" || { echo "release requires clean source" >&2; exit 2; }
        : "${DATABASE_URL:?set DATABASE_URL to the isolated fixture database}"
        stage=$(mktemp -d /opt/ald-web.XXXXXXXX)
        trap 'rm -rf -- "$stage"' EXIT
        chmod 755 "$stage"
        for file in ald-agent ald-artifact ald ald-ebpf ald-trace ald-trace.ald-build.json web_live.py web_truth.py live.py benchmark.py toolchain.txt; do
            install -m 755 "$payload/$file" "$stage/$file"
        done
        git rev-parse HEAD >> "$stage/toolchain.txt"
        cd "$stage"
        ALD_PERFORMANCE_MODE=release python3 -u web_live.py benchmark
        exit ;;
    functional|measure) ;;
    *) echo 'usage: web-run.sh [functional|measure|stage|benchmark]' >&2; exit 2 ;;
esac
cat >"$payload/run" <<'GUEST'
set -eu
ip link set lo up
addgroup -S pg
adduser -S -G pg pg
mkdir -p /run/postgresql /tmp/ald-db
chown pg:pg /run/postgresql /tmp/ald-db
su pg -s /bin/sh -c '/usr/libexec/postgresql16/initdb -A trust --no-locale -D /tmp/ald-db >/dev/null'
su pg -s /bin/sh -c '/usr/libexec/postgresql16/pg_ctl -D /tmp/ald-db -l /tmp/pg.log -w start'
export DATABASE_URL=postgres://pg@127.0.0.1/postgres
GUEST
if [ "${1:-functional}" = measure ]; then
    echo 'ALD_PERFORMANCE_MODE=diagnostic python3 -u web_live.py benchmark' >>"$payload/run"
else
    cat >>"$payload/run" <<'GUEST'
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=localhost \
    -addext subjectAltName=IP:127.0.0.1 -out /tmp/fixture.crt -keyout /tmp/fixture.key >/dev/null 2>&1
chown 1001 /tmp/fixture.key
export ALD_TLS_CERT=/tmp/fixture.crt ALD_TLS_KEY=/tmp/fixture.key
python3 -u web_live.py
GUEST
fi
ALD_GUEST_POSTGRES=1 ALD_TIMEOUT=600 tests/runner/run.sh "$payload"
