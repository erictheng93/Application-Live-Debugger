"""Compare every delivered event from actual Linux probes with the fixture truth table."""
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

from live import ENTRY, LOCAL, RETURN, Live
from matrix import lookup


def load_bias(pid, binary):
    """Return (load bias, executable mapping start, its file offset) of the fixture image."""
    path = os.path.realpath(binary)
    rows = [line.split(None, 5) for line in Path(f"/proc/{pid}/maps").read_text().splitlines()]
    mine = [(int(r[0].split("-")[0], 16), int(r[0].split("-")[1], 16), r[1], int(r[2], 16))
            for r in rows if len(r) == 6 and r[5] == path]
    first = min(mine)
    return first[0] - first[3], [m for m in mine if "x" in m[2]]


def check_aslr(binary="./fixture-3"):
    """PIE is only evidence if the guest randomizes: two loads must differ and the same file offset must resolve."""
    mode = int(Path("/proc/sys/kernel/randomize_va_space").read_text())
    assert mode != 0, "guest has ASLR disabled"
    site = lookup(binary, "fixture_quantity", "sequence")
    code = Path(binary).read_bytes()
    want = code[site["file_offset"]:site["file_offset"] + 16]
    biases = []
    for _ in range(3):
        with Live(fixture=binary, fields=[ENTRY]) as live:
            bias, executable = load_bias(live.fixture.pid, binary)
            # Resolve the same file offset through this process's own mapping and read the live code bytes.
            start, end, _, pgoff = next(m for m in executable if m[3] <= site["file_offset"] < m[3] + m[1] - m[0])
            address = start + site["file_offset"] - pgoff
            with open(f"/proc/{live.fixture.pid}/mem", "rb") as mem:
                mem.seek(address)
                assert mem.read(16) == want, "file offset does not resolve to the expected code"
            session = live.inspect(ENTRY, count=3)
            assert [live.hit(n) for n in range(3)] == ["0,-50,-847", "1,-49,-830", "2,-48,-813"]
            assert [e["result"]["value"] for e in live.wait(session)["events"]] == [0, 1, 2]
            biases.append(bias)
    assert len(set(biases)) > 1, f"ASLR produced identical load bases {biases}"
    print("ASLR_CHECK", json.dumps({"randomize_va_space": mode, "load_bias": [hex(b) for b in biases],
                                    "file_offset": site["file_offset"], "elf_type": "ET_DYN"}), flush=True)


def main():
    check_aslr()
    print("MATRIX_ARTIFACTS", json.dumps({name:hashlib.sha256(Path(name).read_bytes()).hexdigest()
          for name in ("ald-agent", "ald", "ald-artifact", "ald-ebpf")}), flush=True)
    line, = [i for i, text in enumerate(Path("synchronous.rs").read_text().splitlines(), 1)
             if text.strip() == "subtotal + 3"]
    local = {**LOCAL, "location": {"kind": "source_line", "line": line}}
    quantity = {**ENTRY, "function": "calculate_total", "variable": "quantity"}
    for binary, name in [("./scopes-folded", "unused"), ("./scopes", "ald_first_name")]:
        field = {**ENTRY, "function": name, "variable": "value"}
        with Live(fixture=binary, fields=[field]) as live:
            live.cli("inspect", request=field, error="ambiguous_symbol")
            assert live.hit(3) == "3,-47,-796"
    print("MERGE_GUARD erased and retained aliases rejected before attachment", flush=True)
    markers = {line.rsplit("// ", 1)[-1]: number for number, line in
               enumerate(Path("scope_fixture.rs").read_text().splitlines(), 1) if "// " in line}
    shadowing = [({**ENTRY, "function": "scoped", "variable": "level",
                   "location": {"kind": "source_line", "line": markers[mark]}}, delta) for mark, delta in (("inner", 3), ("outer", 5))]
    with Live(fixture="./scopes", fields=[f for f, _ in shadowing]) as live:
        for field, delta in shadowing:
            session = live.inspect(field, count=5)
            assert [live.hit(n) for n in range(5)] == [f"{n},{n-50},{17*n-847}" for n in range(5)]
            final = live.wait(session)
            assert [e["result"] for e in final["events"]] == [{"status": "captured", "value": n + delta} for n in range(5)], final
    print("SHADOW_GUARD inner and outer `level` bindings captured their known values", flush=True)
    unwind = {**RETURN, "function": "maybe_unwind"}
    multi = {**RETURN, "function": "multi_return"}
    tail = {**RETURN, "function": "tail_return"}
    with Live(fixture="./unwind", fields=[unwind, multi, tail]) as live:
        session = live.inspect(unwind, count=2)
        assert live.hit(3) == "3,-47,-796" and live.hit(42) == "caught"
        assert live.hit(4) == "4,-46,-779"
        events = live.wait(session)["events"]
        assert [e["result"]["value"] for e in events] == [3, 4] and all(e["duration_ns"] > 0 for e in events)
        asm = subprocess.check_output(["objdump", "-d", "--disassemble=multi_return", "./unwind"], text=True)
        assert len(re.findall(r"\bretq?\s*$", asm, re.M)) == 5, asm
        inputs = [0, 11, 222, 3333, 4]
        sessions = [live.inspect(multi, count=len(inputs)) for _ in range(2)]
        live.cli("inspect", request=multi, error="quota_exceeded")
        for n in inputs:
            live.hit(n)
        for session in sessions:
            final = live.wait(session)
            events = final["events"]
            assert [e["result"]["value"] for e in events] == [13, 34, 255, 3376, 57], final
            assert final["dropped"] == 0 and all(e["duration_ns"] > 0 for e in events), final
        live.cli("inspect", request=tail, error="unsupported_tail_call")
    print("RET_SITES caught unwind survived; two sessions captured all five exits, third refused; tail call refused", flush=True)
    for opt in range(4):
        fixture = f"./fixture-{opt}"
        cases = [(ENTRY, lambda n:n), (quantity, lambda n:n-50),
                 (local, lambda n:(n-50)*17), (RETURN, lambda n:n*17-847)]
        with Live(fixture=fixture, fields=[field for field,_ in cases]) as live:
            for field, truth in cases:
                if field != RETURN:
                    site = lookup(fixture, field["function"], field["variable"], field["location"].get("line"))
                    if "status" in site:
                        if opt == 3:
                            raise RuntimeError(f"release case unavailable: {site}")
                        live.cli("inspect", request=field, error=site["status"])
                        print("UNAVAILABLE", opt, field, site, flush=True)
                        continue
                session = live.inspect(field)
                for n in range(100):
                    line = live.hit(n)
                    if line != f"{n},{n-50},{n*17-847}":
                        raise ValueError(f"fixture output mismatch at {n}")
                final = live.wait(session)
                values = [e["result"].get("value") for e in final["events"] if e["result"]["status"] == "captured"]
                expected = [truth(n) for n in range(100)]
                if values != expected or final["dropped"] != 0 or final["captured"] != 100:
                    raise ValueError(f"O{opt} {field} mismatch count={len(values)}, first={values[:4]}, reason={final['reason']}")
                if field == RETURN and not all(e["duration_ns"] > 0 for e in final["events"]):
                    raise ValueError("return timing missing")
                print("TRUTH_VALUES", json.dumps({"optimization":opt, "field":field, "inputs":list(range(100)),
                      "expected":expected, "observed":values}), flush=True)
                print("CAPTURE_TRUTH", json.dumps({"optimization":opt,"field":field,
                      "cases":100,"build_id":final["build_id"],"status":final["status"],
                      "dropped":final["dropped"], "probe_detached":final["probe_detached"]}), flush=True)


if __name__ == "__main__":
    main()
