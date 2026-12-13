#!/bin/sh
set -eu
output=$1 names=$2
llvm_nm="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-nm"
python3 - "$llvm_nm" "$output" "$names" "${3:-}" <<'PYBUILD'
import hashlib, json, subprocess, sys
from pathlib import Path

nm, output, names, deployed = sys.argv[1:]
elf = Path(output)
wanted = set(names.split())
sites, sizes, addresses = {}, {}, {}
for row in subprocess.check_output([nm, '--demangle', '--format=posix', '--defined-only', elf], text=True).splitlines():
    parts = row.rsplit(' ', 3)
    if len(parts) == 4 and parts[1] in ('t', 'T', 'W', 'w'):
        pc = int(parts[2], 16)
        addresses[pc] = addresses.get(pc, 0) + 1
    if len(parts) == 4 and parts[0] in wanted and parts[1] in ('t','T'):
        if parts[0] in sites:
            raise ValueError(f'ambiguous compiled name {parts[0]}')
        sites[parts[0]] = pc
        if deployed:
            sizes[parts[0]] = int(parts[3], 16)
if sites.keys() != wanted or len(set(sites.values())) != len(sites):
    raise ValueError(f'missing or folded fixture names: {wanted - sites.keys()}')
evidence = {'distinct_functions': sites}
if deployed:
    def code(path):
        readobj = Path(nm).with_name('llvm-readobj')
        info, = json.loads(subprocess.check_output([readobj, '--elf-output-style=JSON', '--sections', path]))
        data = path.read_bytes()
        sections = {}
        for record in info['Sections']:
            s = record['Section']
            name = s['Name']['Name']
            if s['Flags']['Value'] & 6 != 6 and name != '.note.gnu.build-id':
                continue
            start, size = s['Offset'], s['Size']
            if name in sections or start + size > len(data) or s['Type']['Name'] == 'SHT_NOBITS':
                raise ValueError('invalid executable section')
            sections[name] = (s['Address'], data[start:start + size])
        if '.text' not in sections or '.note.gnu.build-id' not in sections:
            raise ValueError('missing code or Build-ID')
        return sections

    if any(addresses[pc] != 1 or not sizes[name] for name, pc in sites.items()):
        raise ValueError('missing extent or aliased entry')
    if code(elf) != code(Path(deployed)):
        raise ValueError('strip changed code, layout or Build-ID')
    evidence['function_sizes'] = sizes
    elf = Path(deployed)
evidence['sha256'] = hashlib.sha256(elf.read_bytes()).hexdigest()
Path(str(elf) + '.ald-build.json').write_text(json.dumps(evidence) + '\n')
PYBUILD
