#!/bin/sh
set -eu
runner_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
repo=$(CDPATH='' cd -- "$runner_dir/../.." && pwd -P)
if [ "$#" -gt 1 ]; then echo 'usage: run.sh [payload-directory]' >&2; exit 2; fi
if [ "${ALD_RUNNER_MODE:-qemu}" = direct ]; then
    suite=${ALD_DIRECT_SUITE:-}
    case "$suite" in trap_floor|benchmark|session) ;; *) echo "direct mode supports trap_floor, benchmark and session" >&2; exit 2 ;; esac
    test "$#" -eq 1 || { echo "missing direct payload directory" >&2; exit 2; }
    payload=$(CDPATH='' cd -- "$1" && pwd -P)
    test "$payload" = "$repo/target/acceptance/$suite" || { echo "unexpected direct payload path" >&2; exit 2; }
elif [ "$#" -eq 0 ]; then
    payload=$(mktemp -d)
else
    payload=$(cd -- "$1" && pwd)
    test -f "$payload/run" || { echo "payload needs a run script" >&2; exit 2; }
fi
# The container drops CAP_DAC_OVERRIDE, so a mktemp -d payload (mode 0700) would be unreadable.
chmod a+rx "$payload"
test ! -L "$payload/ald-host.tsv" || { echo "unexpected metadata symlink" >&2; exit 2; }
trap 'rm -f "$payload/ald-host.tsv"; rmdir "$payload" 2>/dev/null || true' EXIT
# One shared record of the host side of the build for the guest's ALD_ENV line.
tool() { "$@" 2>&1 | head -1 | tr '\t' ' ' || true; }
{
    virt=unknown
    if command -v systemd-detect-virt >/dev/null 2>&1; then
        if detected=$(systemd-detect-virt); then virt=$detected
        elif [ "$?" -eq 1 ] && [ "$detected" = none ]; then virt=none
        fi
    fi
    runner_class=unspecified
    if [ "${GITHUB_ACTIONS:-}" = true ] && [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ]; then
        runner_class=github-hosted
    elif [ "${ALD_RUNNER_CLASS:-}" = dedicated ]; then
        runner_class=dedicated
    fi
    printf 'runner_class\t%s\nhost_kernel\t%s\nhost_virt\t%s\n' "$runner_class" "$(uname -r)" "$virt"
    printf 'systemd_detect_virt\t%s\nhost_os\t%s\nhost_arch\t%s\n' "$virt" "$(uname -s)" "$(uname -m)"
    printf 'rustc\t%s\n' "$(tool rustc -V)"
    printf 'rustc_ebpf_nightly\t%s\n' "$(tool rustc +nightly-2026-09-28 -V)"
    printf 'cargo\t%s\n' "$(tool cargo -V)"
    printf 'bpf_linker\t%s\n' "$(PATH="$repo/target/ald-tools:$PATH" tool bpf-linker --version)"
    printf 'build_flags\tRUSTFLAGS=%s CARGO_ENCODED_RUSTFLAGS=%s cargo_config=%s\n' "${RUSTFLAGS:-}" "${CARGO_ENCODED_RUSTFLAGS:-}" \
        "$(tr '\n' ';' < "$repo/.cargo/config.toml" 2>/dev/null)"
    printf 'git_commit\t%s\n' "$(git -C "$repo" rev-parse HEAD 2>/dev/null || echo unknown)"
    printf 'git_dirty\t%s\n' "$(test -z "$(git -C "$repo" status --porcelain 2>/dev/null)" && echo no || echo yes)"
    printf 'runner_script_sha256\t%s\n' "$(cat "$runner_dir/run.sh" "$runner_dir/boot" "$runner_dir/init" "$runner_dir/ald_env.py" "$runner_dir/Dockerfile" | { sha256sum 2>/dev/null || shasum -a 256; } | cut -d' ' -f1)"
} > "$payload/ald-host.tsv"
case "${ALD_RUNNER_MODE:-qemu}" in
    direct)
        test "$(uname -s)/$(uname -m)" = Linux/x86_64 || { echo "direct mode requires Linux x86-64" >&2; exit 2; }
        if [ "$suite" = session ]; then
            case "$(uname -r):${ALD_RUNNER_CLASS:-}" in 6.6.*:dedicated) ;; *) echo "TTL verification requires dedicated Linux 6.6 x86-64" >&2; exit 2 ;; esac
        fi
        mode=${ALD_PERFORMANCE_MODE:-release}
        case "$mode" in hosted|release) ;; *) echo "invalid performance mode" >&2; exit 2 ;; esac
        printf 'accelerator\tdirect\n' >> "$payload/ald-host.tsv"
        # Stage only this suite's files. The target runs as a separate UID and the
        # agent validates root ownership of its executable, object and policy.
        if [ "$(id -u)" = 0 ]; then set --; else set -- sudo; fi
        "$@" sh -eu -c '
            workspace=$(mktemp -d /opt/ald-direct.XXXXXXXX)
            trap "rm -rf -- \"$workspace\"" EXIT
            cd "$workspace"
            stage() {
                test -f "$1" && test ! -L "$1" || { echo "expected regular file: $1" >&2; exit 2; }
                install -m "$2" "$1" .
            }
            payload=$1 repo=$2 suite=$3 mode=$4
            stage "$repo/tests/runner/ald_env.py" 0644
            stage "$repo/tests/acceptance/live.py" 0644
            stage "$repo/tests/acceptance/benchmark.py" 0644
            stage "$payload/ald-host.tsv" 0644
            if [ "$suite" != session ]; then stage "$payload/toolchain.txt" 0644; fi
            mkdir fixtures
            cd fixtures
            stage "$repo/fixtures/synchronous.rs" 0644
            cd ..
            stage "$payload/ald-fixture" 0755
            stage "$payload/ald-fixture.ald-build.json" 0644
            stage "$payload/ald-artifact" 0755
            if [ "$suite" = trap_floor ]; then stage "$repo/tests/acceptance/trap_floor.py" 0644; fi
            if [ "$suite:$mode" = trap_floor:hosted ]; then
                export ALD_FLOOR_FIXTURE_ONLY=1
            else
                stage "$payload/ald-agent" 0755
                stage "$payload/ald" 0755
                stage "$payload/ald-ebpf" 0644
            fi
            script="$suite.py"
            if [ "$suite" = session ]; then
                script=session_e2e.py
                stage "$repo/tests/$script" 0644
                stage "$payload/ald-mcp" 0755
                stage "$payload/ald-types" 0755
                stage "$payload/ald-types.ald-build.json" 0644
            fi
            chmod 0755 "$workspace"
            findmnt -T "$workspace" -o TARGET,FSTYPE,OPTIONS
            stat -c "fixture uid=%u gid=%g mode=%a" ./ald-fixture
            python3 ./ald_env.py
            rc=0
            ALD_PERFORMANCE_MODE="$mode" ALD_WARMUP_SECONDS="$5" timeout "$6" python3 -u "$script" || rc=$?
            echo "ALD_GUEST_EXIT=$rc"
            exit "$rc"
        ' sh "$payload" "$repo" "$suite" "$mode" "${ALD_WARMUP_SECONDS:-10}" "${ALD_TIMEOUT:-300}"
        exit ;;
    qemu) ;;
    *) echo "ALD_RUNNER_MODE must be direct or qemu" >&2; exit 2 ;;
esac
case "${ALD_GUEST_POSTGRES:-0}" in
    0) image=ald-phase1-runner ;;
    1) image=ald-phase2-runner ;;
    *) echo "invalid ALD_GUEST_POSTGRES" >&2; exit 2 ;;
esac
docker build -q --build-arg "PHASE2_DB=${ALD_GUEST_POSTGRES:-0}" -t "$image" "$runner_dir" >/dev/null
accel=${ALD_ACCEL:-auto}
if [ "$accel" = auto ]; then
    accel=tcg
    case "$(docker info --format '{{.Architecture}}')" in
        x86_64|amd64)
            # Opening the device read-write is what QEMU needs; existence alone is not enough.
            if docker run --rm --network none --cap-drop=ALL --device /dev/kvm --entrypoint /bin/sh \
                    "$image" -c 'exec 3<>/dev/kvm' >/dev/null 2>&1; then accel=kvm; fi ;;
    esac
fi
case "$accel" in
    kvm) docker run --rm --network none --cap-drop=ALL --device /dev/kvm --entrypoint /bin/sh \
             "$image" -c 'exec 3<>/dev/kvm' || { echo "ALD_ACCEL=kvm but /dev/kvm cannot be opened in the container" >&2; exit 2; }
         set -- --device /dev/kvm ;;
    tcg) set -- ;;
    *) echo "ALD_ACCEL must be auto, kvm or tcg" >&2; exit 2 ;;
esac
docker run --rm --network none --cap-drop=ALL "$@" -e ALD_ACCEL="$accel" --security-opt=no-new-privileges \
    --read-only --tmpfs /tmp:rw,mode=1777 -v "$payload:/payload:ro" \
    -e ALD_TIMEOUT="${ALD_TIMEOUT:-300}" "$image"
