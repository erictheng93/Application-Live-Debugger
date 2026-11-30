"""Print one machine-readable ALD_ENV line describing this guest run (NFR-06)."""
import hashlib
import json
import os
from pathlib import Path

WORK = Path("/work")


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def main():
    host = {}
    meta = WORK / "ald-host.tsv"
    if meta.exists():
        for row in meta.read_text().splitlines():
            key, _, value = row.partition("\t")
            host[key] = value
    cpu = next((r.split(":", 1)[1].strip() for r in Path("/proc/cpuinfo").read_text().splitlines()
                if r.startswith("model name")), None)
    files = {str(p.relative_to(WORK)): sha256(p) for p in sorted(WORK.rglob("*"))
             if p.is_file() and not p.is_symlink() and p != meta}
    aslr = Path("/proc/sys/kernel/randomize_va_space").read_text().strip()
    print("ALD_ENV", json.dumps({"kernel": os.uname().release, "arch": os.uname().machine, "guest_cpu_model": cpu,
                                 "randomize_va_space": aslr, "host": host, "sha256": files},
                                sort_keys=True, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    main()
