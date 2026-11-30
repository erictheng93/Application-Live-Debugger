#!/bin/sh
set -eu
runner_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
if [ "$#" -gt 1 ]; then echo 'usage: run.sh [payload-directory]' >&2; exit 2; fi
if [ "$#" -eq 0 ]; then
    payload=$(mktemp -d)
    trap 'rmdir "$payload"' EXIT
else
    payload=$(cd -- "$1" && pwd)
    test -f "$payload/run" || { echo "payload needs a run script" >&2; exit 2; }
fi
image=$(docker build -q -t ald-phase1-runner "$runner_dir")
accel=${ALD_ACCEL:-auto}
if [ "$accel" = auto ]; then
    accel=tcg
    case "$(docker info --format '{{.Architecture}}')" in
        x86_64|amd64)
            if docker run --rm --network none --cap-drop=ALL --device /dev/kvm --entrypoint /bin/sh \
                    "$image" -c 'test -c /dev/kvm' >/dev/null 2>&1; then accel=kvm; fi ;;
    esac
fi
case "$accel" in
    kvm) set -- --device /dev/kvm ;;
    tcg) set -- ;;
    *) echo "ALD_ACCEL must be auto, kvm or tcg" >&2; exit 2 ;;
esac
docker run --rm --network none --cap-drop=ALL "$@" -e ALD_ACCEL="$accel" --security-opt=no-new-privileges \
    --read-only --tmpfs /tmp:rw,mode=1777 -v "$payload:/payload:ro" \
    -e ALD_TIMEOUT="${ALD_TIMEOUT:-300}" "$image"
