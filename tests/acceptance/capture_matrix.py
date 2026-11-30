"""Compare every delivered event from actual Linux probes with the fixture truth table."""
import hashlib
import json
import shutil
from pathlib import Path

from live import ENTRY, LOCAL, RETURN, Live
from matrix import lookup


def main():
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
    shadowing = [({**ENTRY, "function": "scoped", "variable": "key",
                   "location": {"kind": "source_line", "line": markers[mark]}}, delta) for mark, delta in (("inner", 3), ("outer", 5))]
    with Live(fixture="./scopes", fields=[f for f, _ in shadowing]) as live:
        for field, delta in shadowing:
            session = live.inspect(field, count=5)
            assert [live.hit(n) for n in range(5)] == [f"{n},{n-50},{17*n-847}" for n in range(5)]
            final = live.wait(session)
            assert [e["result"] for e in final["events"]] == [{"status": "captured", "value": n + delta} for n in range(5)], final
    print("SHADOW_GUARD inner and outer `key` bindings captured their known values", flush=True)
    unwind = {**RETURN, "function": "maybe_unwind"}
    entry = {**ENTRY, "function": "maybe_unwind", "variable": "value"}
    with Live(fixture="./unwind", fields=[unwind, entry]) as live:
        assert live.hit(42) == "caught"
        live.cli("inspect", request=unwind, error="unsupported_unwind")
        session = live.inspect(entry, count=2)
        assert live.hit(42) == "caught" and live.hit(3) == "3,-47,-796"
        final = live.wait(session)
        assert final["probe_detached"] and [e["result"]["value"] for e in final["events"]] == [42, 3]
        print("UNWIND_GUARD caught panic and ordinary return verified after rejected attach", flush=True)
    # A return approval that wrongly claims non-unwinding is still refused: the image can raise an unwind.
    shutil.copy("./unwind", "./unwind-claimed")
    claimed = json.loads(Path("./unwind.ald-build.json").read_text())
    claimed["non_unwinding_functions"] = ["ald_fixture::maybe_unwind"]
    Path("./unwind-claimed.ald-build.json").write_text(json.dumps(claimed))
    with Live(fixture="./unwind-claimed", fields=[unwind]) as live:
        live.cli("inspect", request=unwind, error="unsupported_unwind")
    print("UNWIND_GUARD ELF with an unwind entry point refused a claimed non-unwinding return probe", flush=True)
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
