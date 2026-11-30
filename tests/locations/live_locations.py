"""Check named DWARF expressions against independent source and probe truth."""
import json
from pathlib import Path
import subprocess

from live import Live

BINARY = "./locations-fixture"
STACK = {"register_address": {"register": 7, "displacement": 8}}
OPERANDS = {
    "frame_home": STACK,
    "stack_plus": STACK,
    "constant": {"constant": 42},
    "signed_constant": {"constant": (1 << 64) - 17},
    "offset_value": {"register_value": {"register": 5, "displacement": 5}},
}
# Little-endian views of the saved i64 at rsp+8: (type, width, signed).
SLOTS = {f"slot_{t}": (t, int(t[1:]) // 8, t[0] == "i") for t in ("i8", "u8", "i16", "u16", "i32", "u32", "u64")}
# Hand-encoded DW_AT_const_value scalars and the value each must be rendered as.
CONSTANTS = {"i8_min": ("i8", -128), "u8_max": ("u8", 255), "i16_min": ("i16", -32768),
             "u16_max": ("u16", 65535), "i32_max": ("i32", 2**31 - 1), "u32_max": ("u32", 2**32 - 1),
             "i64_min": ("i64", -2**63), "u64_max": ("u64", 2**64 - 1), "flag_true": ("bool", True),
             "flag_false": ("bool", False), "shadowed": ("i64", 7)}
# Expected explicit rejections at line 20 of location_fixture unless a function/line is given.
REJECTED = {
    ("location_fixture", "split_value", 20): "unsupported_location",
    ("location_fixture", "entry_value", 20): "unsupported_location",
    ("location_fixture", "u8_overflow", 20): "unsupported_location",
    ("location_fixture", "empty_location", 20): "optimized_out",
    ("location_fixture", "float_value", 20): "unsupported_type",
    ("location_fixture", "big_endian", 20): "unsupported_type",
    ("location_fixture", "bit_field", 20): "unsupported_type",
    ("location_fixture", "bit_offset", 20): "unsupported_type",
    ("location_fixture", "twin", 20): "ambiguous_symbol",
    ("location_fixture", "frame_home", 21): "unavailable",
    ("location_fixture", "frame_home", 30): "invalid_pc",
    ("location_frame", "fp_home", 41): "unsupported_location",   # before mov %rsp, %rbp
    ("location_rsp", "sp_home", 54): "unsupported_location",     # after the deallocation
    ("location_sync", "cfa_home", 61): "unsupported_location",   # CFI disagrees with the code
    ("location_twin", "argument", None): "ambiguous_symbol",     # second DIE, no second symbol
    ("location_labelled", "argument", None): "ambiguous_symbol", # untyped label alias
    ("location_c", "value", 91): "ambiguous_symbol",  # C block scope begins before its declaration
    ("location_c", "later", 91): "unavailable",       # before the declaration line
    ("location_c", "later", 92): "unavailable",       # on the declaration line
}
# 49 gives rdi = -1, so offset_value (rdi + 5) wraps modulo 2^64 to 4.
SEQUENCES = [0, 44, 49, 50, 51, 100, 2**32 - 1]
# Inputs whose saved i64 reaches the 8/16/32-bit sign boundaries and all-ones.
BOUNDARIES = SEQUENCES + [178, 32818, 2147483698]


def field(name, line=20, function="location_fixture"):
    location = {"kind": "function_entry"} if line is None else {"kind": "source_line", "line": line}
    return {"application_id": "fixture", "function": function, "variable": name, "location": location}


def artifact(function, name, line):
    args = ["./ald-artifact", BINARY, function, name] + ([] if line is None else [str(line)])
    return subprocess.run(args, capture_output=True, text=True)


def approve_assembly_functions():
    # Each hand-written label is one reviewed function. The untyped alias is left out on
    # purpose: the resolver must find it in the ELF, not in this evidence.
    sidecar = Path(BINARY + ".ald-build.json")
    evidence = json.loads(sidecar.read_text())
    for row in subprocess.check_output(["nm", "--defined-only", BINARY], text=True).splitlines():
        address, kind, name = row.split()
        if kind in "tT" and name.startswith("location_") and name != "location_untyped":
            evidence["distinct_functions"][name] = int(address, 16)
    sidecar.write_text(json.dumps(evidence))


def run():
    approve_assembly_functions()
    positions = set()
    expected_ops = {**OPERANDS, **{n: STACK for n in SLOTS}}
    for name, operand in expected_ops.items():
        resolved = json.loads(subprocess.check_output(
            ["./ald-artifact", BINARY, "location_fixture", name, "20"]))
        width = SLOTS.get(name, ("i64", 8))
        assert resolved["operand"] == operand and resolved["type_name"] == width[0], resolved
        positions.add((resolved["pc"], resolved["file_offset"]))
    for name, (ty, value) in CONSTANTS.items():
        resolved = json.loads(subprocess.check_output(
            ["./ald-artifact", BINARY, "location_fixture", name, "20"]))
        assert resolved["type_name"] == ty and resolved["operand"] == {"constant": int(value) % 2**64}, resolved
        positions.add((resolved["pc"], resolved["file_offset"]))
    assert len(positions) == 1
    for (function, name, line), reason in REJECTED.items():
        result = artifact(function, name, line)
        assert result.returncode and not result.stdout and result.stderr.strip() == reason, (function, name, line, result)
    frames = {"fp_home": (43, "location_frame", {"register_address": {"register": 6, "displacement": -8}}),
              "sp_home": (52, "location_rsp", STACK),
              "later": (93, "location_c", {"register_address": {"register": 7, "displacement": 16}})}
    for name, (line, function, operand) in frames.items():
        resolved = json.loads(artifact(function, name, line).stdout)
        assert resolved["operand"] == operand, resolved
    print(f"Offline: {len(expected_ops) + len(CONSTANTS) + len(frames)} resolutions and {len(REJECTED)} rejections matched")

    rejected = [field(n, l, f) for (f, n, l) in REJECTED]
    captured = {name: field(name) for name in [*OPERANDS, *SLOTS, *CONSTANTS]}
    captured.update({name: field(name, line, function) for name, (line, function, _) in frames.items()})
    with Live(fixture=BINARY, fields=[*captured.values(), *rejected]) as live:
        for request, (key, reason) in zip(rejected, REJECTED.items()):
            live.cli("resolve", request=request, error=reason)
        live.cli("inspect", request=rejected[0], error="unsupported_location")
        for name, request in captured.items():
            sequences = SEQUENCES if name in OPERANDS else BOUNDARIES
            session = live.inspect(request, count=len(sequences))
            expected = []
            for sequence in sequences:
                quantity = sequence - 50
                assert live.hit(sequence) == f"{sequence},{quantity},{quantity * 17 + 3}"
                if name in SLOTS:
                    _, width, signed = SLOTS[name]
                    raw = (quantity % 2**64).to_bytes(8, "little")[:width]
                    expected.append(int.from_bytes(raw, "little", signed=signed))
                elif name in CONSTANTS:
                    expected.append(CONSTANTS[name][1])
                else:
                    expected.append({"constant": 42, "signed_constant": -17,
                                     "offset_value": quantity + 5}.get(name, quantity))
            result = live.wait(session, timeout=5)
            assert result["probe_detached"] and result["captured"] == len(expected) and not result["dropped"], result
            values = [event["result"] for event in result["events"]]
            assert values == [{"status": "captured", "value": v} for v in expected], (name, values)
            print(f"{name}: {len(values)} values matched {expected}")
    print(f"All {len(captured)} DWARF paths captured known values; {len(REJECTED)} requests explicitly rejected")


if __name__ == "__main__":
    run()
