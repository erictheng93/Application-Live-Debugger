"""Exercise the production parser child with a repeatable malformed ELF/DWARF corpus."""

import argparse
import hashlib
from itertools import chain
import json
import os
from pathlib import Path
import random
import secrets
import struct
import subprocess
import tempfile
import time


def sections(elf):
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", elf)
    offset, size, count, names_index = header[6], header[11], header[12], header[13]
    headers = [struct.unpack_from("<IIQQQQIIQQ", elf, offset + i * size) for i in range(count)]
    _, _, _, _, start, length, *_ = headers[names_index]
    names = elf[start : start + length]
    return {names[h[0] : names.index(b"\0", h[0])].decode(): (h[4], h[5]) for h in headers}


def mutate(elf):
    rng = random.Random(1721)
    for length in (0, 1, 16, 63, 64, 4096, len(elf) // 2):
        yield elf[:length]
    for section in (".debug_info", ".debug_line", ".debug_abbrev", ".debug_loc", ".eh_frame"):
        if section not in sections(elf):
            continue
        start, size = sections(elf)[section]
        for offset in (0, 8, rng.randrange(size)):
            changed = bytearray(elf)
            count = min(32, size - offset)
            changed[start + offset : start + offset + count] = rng.randbytes(count)
            yield changed


def fuzz_sections(elf, rng, count):
    # Start each case from the known-good local fixture, preserving the ELF container.
    ranges = [(start, size) for name, (start, size) in sections(elf).items()
              if name.startswith(".debug_") and size]
    for _ in range(count):
        start, size = rng.choice(ranges)
        pos = rng.randrange(size)
        length = rng.randint(1, min(32, size - pos))
        sample = bytearray(elf)
        sample[start + pos : start + pos + length] = rng.randbytes(length)
        yield sample


def assert_confinement(proc):
    # Observe the real worker only after its filter is active. It runs single-
    # threaded and holds just the three protocol descriptors at this point.
    while proc.poll() is None:
        try:
            status = dict(line.split(":", 1) for line in Path(f"/proc/{proc.pid}/status").read_text().splitlines())
        except FileNotFoundError:
            break
        if status["Seccomp"].strip() == "2" and status["NoNewPrivs"].strip() == "1":
            assert status["Uid"].split() == ["65534"] * 4
            assert status["Gid"].split() == ["65534"] * 4
            assert not status["Groups"].split()
            for cap in ("CapEff", "CapPrm", "CapInh", "CapAmb"):
                assert int(status[cap], 16) == 0
            assert status["Threads"].strip() == "1"
            assert set(os.listdir(f"/proc/{proc.pid}/fd")) == {"0", "1", "2"}
            limits = Path(f"/proc/{proc.pid}/limits").read_text()
            assert "536870912" in limits
            return
        time.sleep(0.001)
    raise AssertionError("did not observe active seccomp confinement")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=secrets.randbits(64))
    parser.add_argument("--cases", type=int, choices=range(1, 4097), metavar="1..4096", default=64)
    args = parser.parse_args()
    print(f"Parser mutation seed {args.seed}, generated cases {args.cases}", flush=True)
    fixture = Path("ald-fixture")
    elf = fixture.read_bytes()
    identity = json.loads(subprocess.check_output(["./ald-artifact", str(fixture)]))
    evidence = json.loads(Path("ald-fixture.ald-build.json").read_text())
    field = {"application_id": "fixture", "function": "fixture_quantity", "variable": "sequence",
             "location": {"kind": "function_entry"}}
    with tempfile.TemporaryFile() as output:
        # Preserve normal CLI output redirection for an unprivileged operator.
        output.write(b"." * 8192)
        output.flush()
        subprocess.run(["./ald-artifact", str(fixture), "fixture_quantity", "sequence"],
                       stdout=output, user=65534, group=65534, extra_groups=(), check=True)
        output.seek(8192)
        assert json.load(output)["type_name"] == "u32"
    os.mkfifo("input.fifo")
    fifo = subprocess.run(["./ald-artifact", "input.fifo"], capture_output=True, timeout=2)
    assert fifo.returncode and fifo.stderr.strip() == b"regular_file_required"
    cases = rejected = 0
    fixed = ((False, case) for case in chain((elf,), mutate(elf)))
    generated = ((True, case) for case in fuzz_sections(elf, random.Random(args.seed), args.cases))
    for cases, (is_generated, data) in enumerate(chain(fixed, generated), 1):
        # Bind the digest to this exact mutation so malformed DWARF reaches Gimli.
        query = {"field": field, "public_string": False,
                 "artifact": {**identity, "sha256": hashlib.sha256(data).hexdigest()}}
        query["build_evidence"] = {**evidence, "sha256": query["artifact"]["sha256"]}
        print(f"Parser case {cases}", flush=True)
        with tempfile.TemporaryFile() as source:
            source.write(data)
            source.seek(0)
            cmd = ["./ald-agent", "--resolve-worker", json.dumps(query)]
            env = {"ALD_PARSER_PARENT_PID": str(os.getpid())}
            with subprocess.Popen(cmd, stdin=source, pass_fds=(source.fileno(),), stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, env=env) as proc:
                if cases == 1:
                    assert_confinement(proc)
                output, error = proc.communicate(timeout=8)
                assert proc.returncode == 0, (cases, proc.returncode, error)
        assert len(output) <= 2048
        answer = json.loads(output)
        if cases == 1:
            assert answer["Ok"]["type_name"] == "u32", answer
        elif "Err" in answer:
            rejected += 1
        elif not is_generated:
            assert answer["Ok"]["type_name"] == "u32", answer
        else:
            # Mutated type information can legitimately resolve to a different scalar.
            assert answer["Ok"]["byte_width"] in (1, 2, 4, 8), (cases, answer)
    assert rejected >= 7
    print(f"Parser sandbox passed {cases} replayable ELF/DWARF cases; {rejected} rejected.")


if __name__ == "__main__":
    main()
