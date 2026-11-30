# Source after setting target from the repository root.
if [ "$(uname -s)" = Darwin ] && [ -z "${CC_x86_64_unknown_linux_musl:-}" ]; then
    # ring and bundled SQLite compile C for the guest. Reuse the runner's musl ABI.
    sysroot="$PWD/target/ald-tools/phase2-sysroot"
    if [ ! -f "$sysroot/usr/include/stdio.h" ] || [ ! -f "$sysroot/usr/include/linux/version.h" ]; then
        headers=$(mktemp)
        trap 'rm -f "$headers"' EXIT
        docker run --rm --platform linux/amd64 alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc sh -ec \
            'apk add --no-cache musl-dev linux-headers >&2; tar -C / -czf - usr/include' >"$headers"
        mkdir -p "$sysroot"
        tar -xzf "$headers" -C "$sysroot"
        rm -f "$headers"
    fi
    export CC_x86_64_unknown_linux_musl="clang --target=$target --sysroot=$sysroot -isystem $sysroot/usr/include"
    export AR_x86_64_unknown_linux_musl="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-ar"
fi
