"""Compare fixture and offline resolver results against independent ELF tools."""
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess

import fixture_truth


def output(*args):
    return subprocess.check_output(args, text=True)


def denied(args, reasons):
    result = subprocess.run(args, capture_output=True, text=True)
    if result.returncode == 0 or result.stdout or result.stderr.strip() not in reasons:
        raise RuntimeError(f"expected denial {reasons}, received {result!r}")
    return result.stderr.strip()


def lookup(binary, function, variable, line=None):
    args = ["./ald-artifact", binary, function, variable]
    if line is not None:
        args.append(str(line))
    result = subprocess.run(args, capture_output=True, text=True)
    if not result.returncode:
        return json.loads(result.stdout)
    if result.stderr.strip() in {"unsupported_location", "optimized_out", "unavailable", "ambiguous_location"} and not result.stdout:
        return {"status": result.stderr.strip()}
    raise RuntimeError(f"unexpected resolver result {result!r}")


def assert_pie(binary):
    """Every fixture must be a position-independent ET_DYN image (PRD 2.2 PIE/ASLR matrix)."""
    kind = next(line.split(":", 1)[1].split()[0] for line in output("readelf", "-hW", binary).splitlines()
                if line.strip().startswith("Type:"))
    if kind != "DYN":
        raise ValueError(f"{binary} is not ET_DYN: {kind}")
    return kind


def stack_operand(displacement):
    """objdump's AT&T spelling of displacement(%rsp); a zero displacement is printed as (%rsp)."""
    text = "" if displacement == 0 else f"-0x{-displacement:x}" if displacement < 0 else f"0x{displacement:x}"
    return re.escape(f"{text}(%rsp)")


def check_site(binary, code, info, positions, width, expected_line):
    pc = info["pc"]
    if pc not in positions or info["byte_width"] != width:
        raise ValueError(f"invalid instruction boundary or variable width {info}")
    phoff = struct.unpack_from("<Q", code, 32)[0]
    entsize, count = struct.unpack_from("<HH", code, 54)
    offsets = []
    for index in range(count):
        kind, flags, offset, addr, _, size = struct.unpack_from(
            "<IIQQQQ", code, phoff + index * entsize
        )
        if kind == 1 and flags & 1 and addr <= pc < addr + size:
            offsets.append(offset + pc - addr)
    if offsets != [info["file_offset"]]:
        raise ValueError(f"inconsistent file offset {info}")
    if expected_line:
        source = output("addr2line", "-e", binary, hex(pc)).strip()
        if not source.endswith(f"synchronous.rs:{expected_line}"):
            raise ValueError(f"line mismatch {source} vs {expected_line}")


def main():
    print(Path("toolchain.txt").read_text())
    print("PIE_STATIC", json.dumps({name: assert_pie(name) for name in
          [f"./fixture-{opt}" for opt in range(4)] + ["scopes", "scopes-folded", "unwind"]}, sort_keys=True), flush=True)
    local_line, = (i for i, line in enumerate(Path("synchronous.rs").read_text().splitlines(), 1)
                   if line.strip() == "subtotal + 3")
    for opt in range(4):
        binary = f"./fixture-{opt}"
        fixture_truth.main([binary])
        code = Path(binary).read_bytes()
        identity = json.loads(output("./ald-artifact", binary))
        digest = hashlib.sha256(code).hexdigest()
        notes = output("readelf", "-nW", binary)
        if digest != identity["sha256"] or f'Build ID: {identity["build_id"]}' not in notes:
            raise ValueError("ELF identity mismatch")
        disassembly = {int(a, 16): text for a, text in re.findall(
            r"^\s*([0-9a-f]+):\s+\t?(?:[0-9a-f]{2} )+\s*\t(.*)$", output("objdump", "-d", binary), re.M)}
        pcs = set(disassembly)
        starts = {row.split()[2]: int(row.split()[0], 16) for row in output("nm", "-C", "--defined-only", binary).splitlines()
                  if len(row.split()) == 3}
        results = {}
        for function, variable, line, width in [
            ("fixture_quantity", "sequence", None, 4),
            ("calculate_total", "quantity", None, 8),
            ("calculate_total", "subtotal", local_line, 8),
        ]:
            info = lookup(binary, function, variable, line)
            if "pc" in info:
                check_site(binary, code, info, pcs, width, line)
            results[f"{function}.{variable}"] = info
        qualified = lookup(binary, "ald_fixture::calculate_total", "quantity")
        if qualified != results["calculate_total.quantity"]:
            raise ValueError(f"qualified lookup differs {qualified}")
        denied(["./ald-artifact", binary, "other::calculate_total", "quantity"], {"ambiguous_symbol"})
        for key, function in (("calculate_total.quantity", "ald_fixture::calculate_total"),
                              ("fixture_quantity.sequence", "fixture_quantity")):
            info, start = results[key], starts[function]
            home = info.get("operand", {}).get("register_address")
            if opt and info.get("pc") != start:
                raise ValueError(f"O{opt} entry parameter not at the symbol address {info}")
            if opt == 0:
                # A stack home is captured only after objdump shows the prologue's store to it.
                if home is None or home["register"] != 7 or not any(
                        start <= ip < info["pc"] and re.search(rf"mov\S*\s+%\w+,{stack_operand(home['displacement'])}$", text)
                        for ip, text in disassembly.items()):
                    raise ValueError(f"O0 parameter stack home precedes the fixture prologue store {info}")
        if opt == 3 and any("pc" not in v for v in results.values()):
            raise ValueError(f"missing release fixture location {results}")
        denied(["./ald-artifact", binary, "calculate_total", "subtotal", "900000"], {"unavailable"})
        print("MATRIX", json.dumps({"optimization": opt, "target": os.uname().machine, "kernel": os.uname().release,
                "sha256": digest, "build_id": identity["build_id"], "fixture_truth_cases": 101, "resolved_sites": results}, sort_keys=True))
    markers = {line.rsplit("// ", 1)[-1]: number for number, line in
               enumerate(Path("scope_fixture.rs").read_text().splitlines(), 1) if "// " in line}
    denied(["./ald-artifact", "scopes-folded", "unused", "value"], {"ambiguous_symbol"})
    denied(["./ald-artifact", "scopes", "ald_first_name", "value"], {"ambiguous_symbol"})
    symbols = output("nm", "-n", "scopes").splitlines()
    sites = [int(row.split()[0], 16) for row in symbols if row.endswith(("6unused", "7observe"))]
    assert len(set(sites)) == 2, "the no-merge build must preserve distinct addresses"
    denied(["./ald-artifact", "scopes", "duplicate", "value"], {"ambiguous_symbol"})
    # The inner binding shadows the outer one at the inner line; the live matrix checks its value.
    inner = lookup("scopes", "scoped", "level", markers["inner"])
    if not output("addr2line", "-e", "scopes", hex(inner["pc"])).strip().endswith(f"scope_fixture.rs:{markers['inner']}"):
        raise RuntimeError(f"shadowed variable resolved outside its line {inner}")
    # A line of an inlined helper is not a line of the function it was inlined into.
    denied(["./ald-artifact", "scopes", "scoped", "value", str(markers["helper"])], {"unavailable"})
    outer = lookup("scopes", "scoped", "level", markers["outer"])
    if outer.get("type_name") != "u32":
        raise RuntimeError("unique outer variable failed to resolve")
    denied(["./ald-artifact", "scopes", "scoped", "nested", str(markers["outer"])], {"optimized_out"})
    denied(["./ald-artifact", "scopes", "unused", "obsolete"], {"unsupported_location"})
    mutated = bytearray(Path("scopes").read_bytes())
    struct.pack_into("<H", mutated, 18, 183)  # EM_AARCH64
    Path("wrong-target").write_bytes(mutated)
    denied(["./ald-artifact", "wrong-target"], {"unsupported_target"})
    # Complete big-endian ELF64 header, x86-64 e_machine and no optional sections.
    ident = b"\x7fELF" + bytes([2,2,1]) + bytes(9)
    header = struct.pack(">HHIQQQIHHHHHH", 2,62,1,0,0,0,0,64,56,0,64,0,0)
    Path("wrong-endian").write_bytes(ident + header)
    denied(["./ald-artifact", "wrong-endian"], {"unsupported_target"})
    print("Verified scope, ambiguity, optimized-out, unsupported expression, architecture and endian cases")
    output("objcopy", "--strip-debug", "fixture-3", "stripped")
    denied(["./ald-artifact", "stripped"], {"no_debug_info"})
    Path("malformed").write_bytes(b"\x7fELF" + b"fixture-secret-canary")
    denied(["./ald-artifact", "malformed"], {"malformed_elf"})
    print("Verified malformed and stripped artifact rejection")


if __name__ == "__main__":
    main()
