"""Check named DWARF expressions against independent source and probe truth."""
import json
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
SEQUENCES = [0, 44, 50, 51, 100, 2**32 - 1]


def field(name, line=20):
    return {"application_id": "fixture", "function": "location_fixture", "variable": name,
            "location": {"kind": "source_line", "line": line}}


def run():
    positions = set()
    for name, operand in OPERANDS.items():
        resolved = json.loads(subprocess.check_output(
            ["./ald-artifact", BINARY, "location_fixture", name, "20"]))
        assert resolved["operand"] == operand and resolved["type_name"] == "i64", resolved
        positions.add((resolved["pc"], resolved["file_offset"]))
    assert len(positions) == 1
    unsupported = field("split_value")
    out_of_scope = field("frame_home", 21)
    grants = [field(name) for name in OPERANDS] + [unsupported, out_of_scope]
    with Live(fixture=BINARY, fields=grants) as live:
        live.cli("resolve", request=unsupported, error="unsupported_location")
        live.cli("inspect", request=unsupported, error="unsupported_location")
        live.cli("inspect", request=out_of_scope, error="unavailable")
        for name in OPERANDS:
            session = live.inspect(field(name), count=len(SEQUENCES))
            expected = []
            for sequence in SEQUENCES:
                quantity = sequence - 50
                assert live.hit(sequence) == f"{sequence},{quantity},{quantity * 17 + 3}"
                expected.append({"constant": 42, "signed_constant": -17,
                                 "offset_value": quantity + 5}.get(name, quantity))
            result = live.wait(session, timeout=5)
            assert result["probe_detached"] and result["captured"] == len(expected) and not result["dropped"], result
            values = [event["result"] for event in result["events"]]
            assert values == [{"status": "captured", "value": v} for v in expected], (name, values)
            print(f"{name}: {len(values)} values matched {expected}")
    print("All five DWARF paths verified at one instruction; piece and out-of-scope requests rejected")


if __name__ == "__main__":
    run()
