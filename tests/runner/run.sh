#!/bin/sh
set -eu
runner_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
if [ "$#" -gt 1 ]; then echo 'usage: run.sh [payload-directory]' >&2; exit 2; fi
if [ "$#" -eq 0 ]; then
    payload=$(mktemp -d)
else
    payload=$(cd -- "$1" && pwd)
    test -f "$payload/run" || { echo "payload needs a run script" >&2; exit 2; }
fi
# The container drops CAP_DAC_OVERRIDE, so a mktemp -d payload (mode 0700) would be unreadable.
chmod a+rx "$payload"
trap 'rm -f "$payload/ald-host.tsv"; rmdir "$payload" 2>/dev/null || true' EXIT
repo=$(CDPATH='' cd -- "$runner_dir/../.." && pwd)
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
        printf 'accelerator\tdirect\n' >> "$payload/ald-host.tsv"
        # The agent requires root-owned artifacts and a traversable path for its fixture UID.
        if [ "$(id -u)" = 0 ]; then set --; else set -- sudo; fi
        "$@" sh -eu -c '
            workspace=$(mktemp -d /run/ald-direct.XXXXXXXX)
            trap "rm -rf -- \"$workspace\"" EXIT
            cp -RL "$1"/. "$workspace/"
            chmod 0755 "$workspace"
            cd "$workspace"
            python3 "$2/ald_env.py"
            timeout "$3" /bin/sh -e ./run
        ' sh "$payload" "$runner_dir" "${ALD_TIMEOUT:-300}"
        exit ;;
    qemu) ;;
    *) echo "ALD_RUNNER_MODE must be direct or qemu" >&2; exit 2 ;;
esac
image=$(docker build -q -t ald-phase1-runner "$runner_dir")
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
