"""Exercise the production parser child with a repeatable malformed ELF/DWARF corpus."""

import argparse
import hashlib
from itertools import chain
import json
import os
from pathlib import Path
import random
import secrets
import signal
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


def load_offset(elf, pc):
    # Independent of the resolver: map the PC through the executable PT_LOAD headers.
    phoff, = struct.unpack_from("<Q", elf, 32)
    entsize, count = struct.unpack_from("<HH", elf, 54)
    offsets = []
    for i in range(count):
        kind, flags, offset, addr, _, size = struct.unpack_from("<IIQQQQ", elf, phoff + i * entsize)
        if kind == 1 and flags & 1 and addr <= pc < addr + size:
            offsets.append(offset + pc - addr)
    return offsets


def described_location(path):
    # binutils readelf is a second DWARF decoder: return the location and type of
    # `sequence` in fixture_quantity, or None if it cannot describe them.
    dump = subprocess.run(["readelf", "--debug-dump=info", path], capture_output=True, text=True).stdout
    dies, function = [], None
    for line in dump.splitlines():
        if line.startswith(" <") and "Abbrev Number" in line:
            dies.append((int(line[2:line.index(">")]), line, {}))
        elif dies and "DW_AT_" in line:
            name, _, value = line.partition("DW_AT_")[2].partition(":")
            dies[-1][2][name.strip()] = value.strip()
    def name(attrs):
        return attrs.get("name", "").rsplit(": ", 1)[-1]
    for depth, header, attrs in dies:
        if "DW_TAG_subprogram" in header:
            function = depth if name(attrs) == "fixture_quantity" else None
        elif function is not None and depth == function + 1 and name(attrs) == "sequence":
            return attrs.get("location"), attrs.get("type")
    return None


def assert_confinement(proc):
    # Observe the real worker only after its filter is active. It runs single-
    # threaded and holds no descriptor beyond the three protocol ones.
    while proc.poll() is None:
        try:
            status = dict(line.split(":", 1) for line in Path(f"/proc/{proc.pid}/status").read_text().splitlines())
        except FileNotFoundError:
            break
        if status["Seccomp"].strip() == "2" and status["NoNewPrivs"].strip() == "1":
            # Freeze the worker so it cannot exit between the checks below; a fast worker
            # that already became a zombie has an empty fd table and is observed again.
            os.kill(proc.pid, signal.SIGSTOP)
            try:
                frozen = Path(f"/proc/{proc.pid}/status").read_text()
                for _ in range(1000):
                    if "State:\tT" in frozen or "State:\tZ" in frozen:
                        break
                    time.sleep(0.001)
                    frozen = Path(f"/proc/{proc.pid}/status").read_text()
                if "State:\tT" not in frozen:
                    return False
                return observe_confined(proc, status)
            finally:
                os.kill(proc.pid, signal.SIGCONT)
        time.sleep(0.001)
    return False


def observe_confined(proc, status):
    assert status["Uid"].split() == ["65534"] * 4
    assert status["Gid"].split() == ["65534"] * 4
    assert not status["Groups"].split()
    for cap in ("CapEff", "CapPrm", "CapInh", "CapAmb"):
        assert int(status[cap], 16) == 0
    assert status["Threads"].strip() == "1"
    fds = {fd: os.readlink(f"/proc/{proc.pid}/fd/{fd}") for fd in os.listdir(f"/proc/{proc.pid}/fd")}
    # The worker drops stdin once the image is read, so 0 may already be closed.
    assert {"1", "2"} <= set(fds) <= {"0", "1", "2"}, fds
    assert "536870912" in Path(f"/proc/{proc.pid}/limits").read_text()
    return True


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
    entry = int(next(row.split()[0] for row in subprocess.check_output(["nm", "--defined-only", str(fixture)], text=True).splitlines()
                     if row.endswith(" fixture_quantity")), 16)
    # Source and ABI truth: the first u32 argument is in rdi (DWARF register 5) at the symbol address.
    truth = {"value_type": "unsigned", "pc": entry, "file_offset": load_offset(elf, entry)[0], "type_name": "u32",
             "byte_width": 4, "operand": {"register": 5}}
    original = described_location(str(fixture))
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
            for attempt in range(50):
                source.seek(0)
                with subprocess.Popen(cmd, stdin=source, pass_fds=(source.fileno(),), stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE, env=env) as proc:
                    observed = cases != 1 or assert_confinement(proc)
                    output, error = proc.communicate(timeout=8)
                if observed:
                    break
            assert observed, "did not observe active seccomp confinement"
            assert proc.returncode == 0, (cases, proc.returncode, error)
        assert len(output) <= 2048
        answer = json.loads(output)
        if "Err" in answer:
            assert cases > 1, answer
            rejected += 1
        elif answer["Ok"] != truth:
            # Only a mutation that a second decoder also sees as changing the variable may
            # change the answer; anything else is a wrongly reported success.
            Path("mutated").write_bytes(data)
            changed = described_location("mutated")
            assert changed is not None and changed != original, (is_generated, cases, answer, changed)
            print(f"Parser case {cases} resolved its mutated description {changed}", flush=True)
    assert rejected >= 7
    # The worker rejects an input larger than the approved maximum before reading it.
    with tempfile.TemporaryFile() as source:
        source.truncate(256 * 1024 * 1024 + 1)
        proc = subprocess.run(["./ald-agent", "--resolve-worker", "{}"], stdin=source, capture_output=True, timeout=8,
                              env={"ALD_PARSER_PARENT_PID": str(os.getpid())})
        assert proc.returncode and not proc.stdout, proc
    print(f"Parser sandbox passed {cases} replayable ELF/DWARF cases; {rejected} rejected; every success matched source/ABI truth; oversized input refused.")


if __name__ == "__main__":
    main()
