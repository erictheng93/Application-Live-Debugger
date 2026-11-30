#!/bin/sh
set -eu
output=$1 names=$2
llvm_nm="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-nm"
python3 - "$llvm_nm" "$output" "$names" <<'PYBUILD'
import hashlib, json, subprocess, sys
from pathlib import Path

nm, output, names = sys.argv[1:]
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
Path(output + '.ald-build.json').write_text(json.dumps({
    'sha256': hashlib.sha256(elf.read_bytes()).hexdigest(), 'distinct_functions': sites}) + '\n')
PYBUILD
