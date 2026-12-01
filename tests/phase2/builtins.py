"""Run in the isolated Linux runner, with the same marker object source as ald-trace."""
import json
import time

from live import Live

probes = {"http": ("end", 333), "sql": ("end", 75000), "sync": ("end", 34), "future": ("ready", 7)}
fields = [dict(application_id="fixture", function=f"ald_{probe}_v1", variable="measurement",
               location={"kind": "function_entry"}) for probe in (*probes, "future_terminal")]

def enable(live):
    live.agent.terminate()
    live.agent.wait()
    (live.root / "agent.sock").unlink(missing_ok=True)
    policy = json.loads(live.policy.read_text())
    policy["applications"][0]["adapter_version"] = 1
    live.policy.write_text(json.dumps(policy))
    live.start_agent()


# The target matches its own independent digest/site approval but declares another ABI.
with Live(fixture="./ald-markers-other", fields=fields) as live:
    enable(live)
    live.cli("resolve", request=fields[0])
    live.cli("builtin", "fixture", "http", error="version_mismatch")

with Live(fixture="./ald-markers", fields=fields) as live:
    binding = live.cli("register", "fixture")
    target = {k: binding[k] for k in ("pid","boot_id","start_time_ticks","build_id","sha256")}
    live.cli("resolve", request={**fields[0],"expected_target":target})
    live.cli("inspect", request={**fields[0],"expected_target":{**target,"start_time_ticks":0}},error="build_mismatch")
    live.cli("builtin", "fixture", "http", error="version_mismatch")
    enable(live)
    try:
        ids = {probe: live.cli("builtin", "fixture", probe)["session_id"] for probe in probes}
    except RuntimeError:
        time.sleep(1.2)
        for log in live.root.glob("*.jsonl"):
            print(log.read_text(), flush=True)
        raise
    for n in (40, 41, 42):
        live.hit(n)
    for probe, session in ids.items():
        deadline = time.monotonic() + 5
        while len((r := live.cli("status", session))["events"]) < 3:
            assert time.monotonic() < deadline, r
        # The marker fixture calls each probe on its main Linux thread.
        for event in r["events"]:
            assert event["execution"] == {"thread_id": target["pid"]}
            assert "thread_id" not in event
        row = r["events"][-1]["result"]["value"]
        phase, duration = probes[probe]
        assert (row["request_id"], row["operation"], row["phase"], row["elapsed_us"]) == (0x8000002a, probe, phase, duration), row
        if probe == "http":
            assert r["sampled_http_status_counts"] == {"200": 3}
        assert "workload_tag" not in row
        if probe == "sql":
            assert r["not_captured"]["invalid_marker"] == 1 and r["captured"] == 2
            assert r["events"][0]["result"] == {"status":"invalid_marker"}
            assert r["events"][1]["result"]["value"]["query_fingerprint"] == "pg_sleep_length_v1"
        assert row["http_status"] == (200 if probe == "http" else None)
        assert row["query_fingerprint"] == ("pg_sleep_octet_length_v1" if probe == "sql" else None)
        assert live.cli("cancel", session)["probe_detached"]
    session = live.cli("builtin", "fixture", "future_terminal")["session_id"]
    live.hit(43)
    deadline = time.monotonic() + 5
    while not (r := live.cli("status", session))["events"]:
        assert time.monotonic() < deadline, r
    terminal = r["events"][0]["result"]["value"]
    assert (terminal["request_id"], terminal["operation"], terminal["phase"]) == (0x8000002b, "future", "ready")
    assert live.cli("cancel", session)["probe_detached"]
    print("BUILTIN_ABI five live Aya probes, ABI mismatch rejected, invalid SQL counted, both valid fingerprints captured and detached")
