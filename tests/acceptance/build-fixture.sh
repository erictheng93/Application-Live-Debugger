#!/bin/sh
# Emit build evidence only for the bytes produced by this compile.
set -eu
source=$1 output=$2 opt=$3 panic=$4
shift 4
case "$opt" in 0|1|2|3) ;; *) exit 2 ;; esac
case "$panic" in abort|unwind) ;; *) exit 2 ;; esac
rustc +nightly-2026-09-28 --edition=2024 --crate-name ald_fixture --target x86_64-unknown-linux-musl \
    "$@" -C linker=rust-lld -C link-arg=--build-id=sha1 -C link-arg=--icf=none \
    -C opt-level="$opt" -C debuginfo=2 -C strip=none -Zmerge-functions=disabled \
    -C panic="$panic" "$source" -o "$output"
# Explicitly name the reviewed functions in the translation unit; dependencies have their own build settings.
case "$source" in
    fixtures/synchronous.rs) names='fixture_quantity ald_fixture::calculate_total' ;;
    fixtures/types.rs) names='observe_i8 observe_i16 observe_i32 observe_i64 observe_isize observe_u8 observe_u16 observe_u32 observe_u64 observe_usize observe_bool observe_text' ;;
    tests/acceptance/scope_fixture.rs) names='ald_fixture::scoped ald_fixture::unused ald_fixture::observe ald_fixture::first::duplicate ald_fixture::second::duplicate ald_first_name' ;;
    tests/acceptance/unwind_fixture.rs) names='ald_fixture::maybe_unwind' ;;
    tests/protection/fixture.rs) names='fixture_quantity' ;;
    tests/locations/target.rs) names='location_fixture' ;; # Hand-authored unique assembly label.
    *) names=${ALD_FIXTURE_FUNCTIONS:?provide the reviewed fixture function names} ;;
esac
llvm_nm="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-nm"
python3 - "$llvm_nm" "$output" "$names" "$panic" "$source" <<'PYBUILD'
import hashlib, json, subprocess, sys
from pathlib import Path

nm, output, names, panic, source = sys.argv[1:]
elf = Path(output)
wanted = set(names.split())
sites = {}
for row in subprocess.check_output([nm, '--demangle', '--format=posix', '--defined-only', elf], text=True).splitlines():
    parts = row.rsplit(' ', 3)
    if len(parts) == 4 and parts[0] in wanted and parts[1] in ('t','T'):
        if parts[0] in sites:
            raise ValueError(f'ambiguous compiled name {parts[0]}')
        sites[parts[0]] = int(parts[2], 16)
if sites.keys() != wanted or len(set(sites.values())) != len(sites):
    raise ValueError(f'missing or folded fixture names: {wanted - sites.keys()}')
# Only this reviewed pure-Rust call graph gets a non-unwinding return approval.
returns = ['ald_fixture::calculate_total'] if panic == 'abort' and source == 'fixtures/synchronous.rs' else []
Path(output + '.ald-build.json').write_text(json.dumps({
    'sha256': hashlib.sha256(elf.read_bytes()).hexdigest(), 'distinct_functions': sites,
    'non_unwinding_functions': returns}) + '\n')
PYBUILD
