#!/bin/sh
# Scan both resolved dependency graphs. Full reports and a compact summary go to target/release-evidence,
# outside the checkout's tracked files, so later runs do not record a dirty tree.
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
        --config "$repo/scripts/release/deny.toml" check --show-stats advisories bans licenses sources > "$out/$workspace-licenses.log" 2>&1 || {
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
# Compact summary of the reports above. Unmaintained notices must match a documented ignore in deny.toml.
python3 - "$out" scripts/release/deny.toml target/release-evidence/supply-chain-summary.json <<'SUMMARY'
import hashlib, json, re, subprocess, sys
from pathlib import Path

out, deny, dest = map(Path, sys.argv[1:])
allowed = set(re.findall(r'id = "(RUSTSEC-[0-9-]+)"', deny.read_text()))


def version(*cmd):
    lines = subprocess.run(cmd, capture_output=True, text=True).stdout.splitlines()
    return lines[0] if lines else "unavailable"


summary = {"tools": {"rustc": version("rustc", "-V"), "cargo": version("cargo", "-V"),
                     "cargo-audit": version("cargo", "audit", "--version"),
                     "cargo-deny": version("cargo", "deny", "--version"),
                     "cargo-cyclonedx": version("cargo", "cyclonedx", "--version")},
           "lockfile_sha256": {f: hashlib.sha256(Path(f).read_bytes()).hexdigest() for f in ("Cargo.lock", "probe/Cargo.lock")},
           "deny_toml_sha256": hashlib.sha256(deny.read_bytes()).hexdigest(), "workspaces": {}}
for name, sbom in (("runtime", "application-live-debugger"), ("probe", "ald-ebpf")):
    audit = json.loads((out / f"{name}-rustsec.json").read_text())
    notices = [w["advisory"]["id"] for kind in audit.get("warnings", {}).values() for w in kind if w.get("advisory")]
    if set(notices) - allowed:
        raise SystemExit(f"{name}: advisory notices without a documented ignore: {sorted(set(notices) - allowed)}")
    deny_log = (out / f"{name}-licenses.log").read_text().splitlines()
    summary["workspaces"][name] = {
        "sbom_components": len(json.loads((out / f"{sbom}.cdx.json").read_text()).get("components", [])),
        "rustsec_vulnerabilities": [v["advisory"]["id"] for v in audit["vulnerabilities"]["list"]],
        "rustsec_notices_with_documented_ignore": sorted(set(notices)),
        "rustsec_database": {k: audit["database"].get(k) for k in ("advisory-count", "last-commit", "last-updated")},
        "cargo_deny_checks": "advisories bans licenses sources",
        "cargo_deny_result": [" ".join(m) for m in re.findall(r"(advisories|bans|licenses|sources) (ok|FAILED)", "\n".join(deny_log))]}
ran = {result for w in summary["workspaces"].values() for result in w["cargo_deny_result"]}
if ran != {f"{check} ok" for check in ("advisories", "bans", "licenses", "sources")}:
    raise SystemExit(f"cargo-deny did not report ok for all four checks: {sorted(ran)}")
dest.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
SUMMARY
