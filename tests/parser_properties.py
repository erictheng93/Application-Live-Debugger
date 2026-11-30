"""Generate valid Rust/DWARF inputs and check scalar entry resolutions against the source."""
import argparse
import json
import os
from pathlib import Path
import random
import secrets
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", type=Path)
    parser.add_argument("--seed", type=int, default=secrets.randbits(64))
    args = parser.parse_args()
    tool = args.artifact.resolve()
    print(f"parser generator seed {args.seed}", flush=True)
    rng = random.Random(args.seed)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        source = root / "generated.rs"
        elf = root / "generated"
        for build in range(3):
            functions, calls, cases = [], [], []
            for i in range(12):
                ty = rng.choice(["u8", "i8", "u16", "i16", "u32", "i32", "u64", "i64"])
                name = f"field_{i}_{rng.getrandbits(32):x}"
                delta = rng.randint(1, 127)
                # Volatile black boxes and distinct u64 results keep these ordinary functions observable.
                functions.append(f'#[inline(never)] #[unsafe(no_mangle)] pub extern "C" fn {name}(value: {ty}) -> u64 '
                                 f'{{ (std::hint::black_box(value) as u64).wrapping_add({i * 128 + delta}) }}')
                calls.append(f'std::hint::black_box({name}(std::hint::black_box(1)));')
                cases.append((name, ty))
            source.write_text('\n'.join(functions + ['fn main() {', *calls, '}']))
            builder = Path(__file__).resolve().parent / "acceptance" / "build-fixture.sh"
            subprocess.run([builder, source, elf, str(build + 1), "abort"], check=True,
                           env={**os.environ, "ALD_FIXTURE_FUNCTIONS": " ".join(name for name, _ in cases)})
            for name, ty in cases:
                result = json.loads(subprocess.check_output([tool, elf, name, 'value'], timeout=8))
                assert (result['type_name'], result['byte_width'], result['operand']) == (
                    ty, int(ty[1:]) // 8, {'register': 5}), (name, result)
    print('36 generated ELF/DWARF scalar resolutions matched their source and ABI.')


if __name__ == '__main__':
    main()
