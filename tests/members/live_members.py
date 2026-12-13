"""Compare exact-build capture plans and every delivered value against independent truths."""
import hashlib
import json
import subprocess
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from live import CANARY, ENTRY
from session_e2e import Live, Mcp

fields = [{**ENTRY, "function": "observe_order", "variable": f"order.customer.{name}"}
          for name in ("id", "label", "category", "values")]
public = [{k: v for k, v in field.items() if k != "application_id"} | {"literals": ["public", "ready"]}
          for field in fields[1:3]]


def truth(name, i):
    if name == "label" and i % 3:
        return {"status": ["", "redacted", "truncated"][i % 3]}
    if name == "values" and i == 99:
        return {"status": "truncated"}
    value = {"id": i, "label": "public", "category": "ready", "values": [i, -i]}[name]
    return {"status": "captured", "value": value}


for opt in range(4):
    binary = f"./member-{opt}"
    for variable, status in [
        ("order.customer.optional", "unsupported_type"),
        ("order.customer.outcome", "unsupported_type"),
        ("order.customer.ratio", "unsupported_type"),
        ("order.a.b.c.d", "path_too_deep"),
    ]:
        lookup = subprocess.run(["./ald-artifact", binary, "observe_order", variable], capture_output=True, text=True)
        assert lookup.returncode and lookup.stderr.strip() == status, (variable, lookup)
    with Live(fixture=binary, fields=fields, public_strings=public) as live:
        condition = {"op": ">=", "value": 42}
        for field in fields[1:]:
            live.cli("inspect", request={**field, "condition": condition}, error="unsupported_type")
        session = live.inspect({**fields[0], "condition": condition}, count=1)
        live.hit(41)
        live.hit(42)
        report = live.wait(session)
        assert report["condition_unmatched"] == 1 and report["events"][0]["result"] == truth("id", 42)
        for field in fields:
            name = field["variable"].split(".")[-1]
            plan = json.loads(subprocess.check_output(["./ald-artifact", binary, "observe_order", field["variable"]]))
            if name == "id":
                # repr(C) places the private u64 at bytes 0..8, and the approved u32 at 8..12.
                assert plan["members"]["offset"] == 8 and plan["byte_width"] == 4
            session = live.inspect(field)
            for i in range(100):
                assert live.hit(i) == f"{i},{i-50},{17*i-847}"
                # This matrix checks value correctness. Let the consumer drain each batch
                # before emitting another, so slow emulators do not exercise the loss gate.
                if i % 25 == 24 and i != 99:
                    deadline = time.monotonic() + 3
                    while len(live.cli("status", session)["events"]) < i + 1:
                        assert time.monotonic() < deadline, "agent did not drain fixture batch"
                        time.sleep(0.01)
            report = live.wait(session)
            expected = [truth(name, i) for i in range(100)]
            assert [e["result"] for e in report["events"]] == expected, (opt, name, report)
            if name == "label":
                client = Mcp(live)
                try:
                    assert client.tool("session_status", {"session_id": session})["events"] == report["events"]
                finally:
                    client.close()
            assert report["dropped"] == 0 and CANARY not in json.dumps(report)
            assert CANARY not in (live.root / "audit.jsonl").read_text()
            print(f"PASS O{opt} {name} 100 events", flush=True)
        live.cli("inspect", request={**fields[0], "variable": "order.customer.private"}, error="unauthorized")

# Keep valid build evidence while changing the slice layout name in DWARF. The
# resolver must reject this build even though its machine code and symbols match.
with TemporaryDirectory() as tmp:
    original = Path("member-3")
    data = original.read_bytes()
    assert data.count(b"data_ptr\0") == 1
    data = data.replace(b"data_ptr\0", b"bad_slot\0")
    altered = Path(tmp) / "layout"
    altered.write_bytes(data)
    evidence = json.loads(Path("member-3.ald-build.json").read_text())
    evidence["sha256"] = hashlib.sha256(data).hexdigest()
    altered.with_suffix(".ald-build.json").write_text(json.dumps(evidence))
    lookup = subprocess.run(["./ald-artifact", altered, "observe_order", "order.customer.category"],
                            text=True, capture_output=True)
    assert lookup.returncode and lookup.stderr.strip() == "unsupported_type", lookup
    print("PASS rejected unrecognized build-specific slice layout")
