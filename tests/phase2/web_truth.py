"""Guest builtin workload and host-side replay of raw agent snapshots against HTTP receipts."""
import asyncio
import base64
from collections import Counter, defaultdict
import gzip
import hashlib
import json
import os
import ssl
from pathlib import Path
import sys
import time

PROBES = ("http", "sql", "sync", "future_terminal", "future")
CANARIES = ("private-header-canary", "phase2-private-sql-canary", "SELECT pg_sleep", "octet_length($2")
SPANS = ("http", "sync", "future", "sql")
FINGERPRINTS = ("pg_sleep_octet_length_v1", "pg_sleep_length_v1")


def encode(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


def scan(raw):
    assert all(s.encode() not in raw for s in CANARIES), "private data in capture surface"


def emit(record):
    data = base64.b64encode(gzip.compress(encode(record), mtime=0)).decode()
    for i in range(0, len(data), 1024):
        print("WEB_DATA", data[i:i+1024])
    print("WEB_END", flush=True)


async def batch(live, requests, gated):
    import httpx

    tls = ssl.create_default_context(cafile=os.environ["ALD_TLS_CERT"])
    base = f"https://{live.client.host}:{live.client.port}"
    async with httpx.AsyncClient(base_url=base, http2=True, verify=tls, timeout=60, trust_env=False,
                                 limits=httpx.Limits(max_connections=1)) as client:
        assert (await client.get("/peak")).http_version == "HTTP/2"
        async def issue(sequence, mode):
            headers = {"x-fixture-canary":"private-header-canary", "x-ald-proof":"1"}
            if gated:
                headers["x-ald-batch"] = "1"
            response = await client.get(f"/request/{sequence}/{mode}", headers=headers)
            assert response.http_version == "HTTP/2"
            body = response.json()
            context, *spans = body["ids"]
            assert len(spans) == len(SPANS) and all(type(s) is int and s > 0 for s in spans)
            return dict(sequence=sequence, mode=mode, status=response.status_code, context=context,
                        spans=dict(zip(SPANS, spans)), marker_windows=body["marker_windows"])
        return await asyncio.wait_for(asyncio.gather(*(issue(*r) for r in requests)), 90)


def get_number(live, path):
    live.client.request("GET", path)
    response = live.client.getresponse()
    assert response.status == 200
    return int(response.read())


def capture(live, idx, probes, requests, gated):
    ids = {k: live.cli("builtin", "fixture", k)["session_id"] for k in probes}
    receipts = asyncio.run(batch(live, requests, gated))
    sessions = {}
    for probe, sid in ids.items():
        deadline = time.monotonic() + 3
        expected = sum(probe != "sql" or mode != "cancel" for _, mode in requests)
        while True:
            status = live.cli("status", sid)
            if probe == "future":
                delivered = sum(e["result"].get("value", {}).get("phase") in ("ready", "cancel")
                                for e in status["events"])
            else:
                delivered = status["captured"]
            if delivered >= expected or status["probe_detached"] or time.monotonic() >= deadline:
                break
            time.sleep(.05)
        if not status["probe_detached"]:
            status = live.cli("cancel", sid)
        assert status["probe_detached"], status["reason"]
        sessions[probe] = status
    return dict(evidence_version=2, batch=idx, gated=gated, receipts=receipts, sessions=sessions)


def thread_spread(request_threads, total_requests):
    by_request = defaultdict(set)
    for request_id, tid in request_threads:
        if request_id is not None:
            by_request[request_id].add(tid)
    known = len(by_request)
    multiple = sum(len(tids) > 1 for tids in by_request.values())
    return dict(known_requests=known, multi_thread_requests=multiple,
                unknown_requests=total_requests - known, multi_thread_rate=multiple / known if known else None)


def check(records):
    version = records[0].get("evidence_version", 1)
    assert version in (1, 2) and all(r.get("evidence_version", 1) == version for r in records)
    request_threads = []
    contexts, spans, observations = set(), set(), []
    counts, http, fingerprints = Counter(), Counter(), Counter()
    per_probe = defaultdict(Counter)
    for rec in records:
        receipts, expected = {}, {}
        # Archives from the pre-release ABI contain an independent sequence tag.
        # New receipts identify the call by its CLOCK_MONOTONIC window and duration.
        timed = "marker_windows" in rec["receipts"][0]
        assert version == 1 or timed
        windows = defaultdict(list)
        remaining_windows = set()
        for r in rec["receipts"]:
            seq, mode, context = r["sequence"], r["mode"], r["context"]
            assert context > 0 and context not in contexts
            contexts.add(context)
            assert not spans.intersection(r["spans"].values()) and len(set(r["spans"].values())) == 4
            spans.update(r["spans"].values())
            assert ("marker_windows" in r) == timed
            tag = seq if timed else seq % 251 + 1
            if timed:
                probes_in_receipt = Counter(w["probe"] for w in r["marker_windows"])
                for op in ("http", "sync", "future_terminal", "sql"):
                    required = int(op != "sql" or mode != "cancel")
                    assert probes_in_receipt[op] == required, ("receipt marker count", seq, op)
                assert probes_in_receipt["future"] >= 3, ("incomplete future receipt", seq)
                for i, w in enumerate(r["marker_windows"]):
                    assert w["probe"] in PROBES and 0 < w["thread_id"] <= 0x7fffffff and 0 < w["before_ns"] <= w["after_ns"]
                    if w["probe"] in rec["sessions"]:
                        key = seq, i
                        remaining_windows.add(key)
                        windows[w["probe"], w["thread_id"], w["elapsed_us"]].append((w["before_ns"], w["after_ns"], key))
            assert tag not in receipts
            receipts[tag] = r
            assert r["status"] == {"error": 500, "cancel": 408}.get(mode, 200)
            for probe in rec["sessions"]:
                if probe != "sql" or mode != "cancel":
                    expected[probe, tag] = 1
        seen = defaultdict(list)
        for probe, snap in rec["sessions"].items():
            scan(encode(snap))
            counts["kernel_drops"] += snap["dropped"]
            counts["not_captured"] += sum(snap["not_captured"].values())
            assert snap["probe_detached"] and snap["captured"] == len(snap["events"])
            statuses = Counter()
            span_slots = {}
            for ordinal, event in enumerate(snap["events"], 1):
                assert event["session_id"] == snap["session_id"] and event["build_id"] == snap["build_id"]
                assert event["function"] == f"ald_{probe}_v1" and event["result"]["status"] == "captured"
                v = event["result"]["value"]
                if timed:
                    assert "workload_tag" not in v
                    if version == 2:
                        assert "thread_id" not in event and set(event["execution"]) == {"thread_id"}
                        tid = event["execution"]["thread_id"]
                        assert type(tid) is int and 0 < tid <= 0x7fffffff
                    else:
                        tid = event["thread_id"]
                    matches = [key for lo, hi, key in windows[probe, tid, v["elapsed_us"]]
                               if lo <= event["timestamp_ns"] <= hi]
                    assert len(matches) <= 1, ("ambiguous receipt windows", probe, event["timestamp_ns"])
                    if not matches:
                        counts["unexpected"] += 1
                        continue
                    key = matches[0]
                    tag = key[0]
                    if key not in remaining_windows:
                        counts["duplicates"] += 1
                    remaining_windows.discard(key)
                else:
                    tag = v["workload_tag"]
                r = receipts.get(tag)
                if not r:
                    counts["unexpected"] += 1
                    continue
                op = "future" if probe == "future_terminal" else probe
                mode, phase = r["mode"], v["phase"]
                expected_id = None if mode == "unknown" else r["context"]
                key = probe, tag
                seen[key].append(phase)
                counts["cross_request_mismatches"] += int(v["request_id"] != expected_id)
                mismatch = v["request_id"] != expected_id or v["operation"] != op
                if op == "http":
                    mismatch |= v["http_status"] != r["status"]
                    statuses[str(v["http_status"])] += 1
                    if rec["gated"]:
                        http[str(v["http_status"])] += 1
                if op == "sql":
                    mismatch |= v["query_fingerprint"] != FINGERPRINTS[r["sequence"] % 2]
                    fingerprints[v["query_fingerprint"]] += 1
                if op == "sql" and mode == "slow":
                    assert v["elapsed_us"] >= 75000
                if op == "sync" and mode == "sync_slow":
                    assert v["elapsed_us"] >= 8000
                if rec["gated"]:
                    counts["unknown" if v["request_id"] is None else "associated"] += 1
                    per_probe[probe]["unknown" if v["request_id"] is None else "associated"] += 1
                counts["mismatches"] += int(mismatch)
                if not timed and len(seen[key]) > 1 and probe != "future":
                    counts["duplicates"] += 1
                row = {k: v[k] for k in ("request_id", "operation", "phase", "elapsed_us",
                                         "http_status", "query_fingerprint")}
                if version == 2:
                    row["execution"] = {"thread_id": tid}
                    if rec["gated"]:
                        request_threads.append((v["request_id"], tid))
                if timed:
                    # The fixture emits one span per known request and operation.
                    # Unknown events stay separate. Only agent values enter the archive.
                    slot = (span_slots.setdefault(v["request_id"], ordinal)
                            if v["request_id"] is not None else ordinal)
                else:
                    row["workload_tag"] = slot = tag
                row["span_id"] = (snap["session_id"] << 8) | slot
                observations.append((event["timestamp_ns"], row))
            if probe == "http":
                assert snap["sampled_http_status_counts"] == dict(statuses)
        if timed:
            counts["missing"] += len(remaining_windows)
        for key in expected:
            probe, tag = key
            phases = seen.pop(key, [])
            if not phases:
                if not timed:
                    counts["missing"] += 1
                continue
            if probe in ("future", "future_terminal"):
                end = "cancel" if receipts[tag]["mode"] == "cancel" else "ready"
                if probe == "future":
                    assert phases[0] == "start" and phases[-1] == end and set(phases[1:-1]) == {"poll"}, phases
                else:
                    assert phases == [end], phases
            else:
                assert all(phase == "end" for phase in phases), phases
        counts["unexpected"] += sum(map(len, seen.values()))
    lost = counts["missing"]
    n = counts["associated"] + counts["unknown"]
    rate = counts["associated"] / (n + lost)
    summary = dict(requests=sum(len(r["receipts"]) for r in records if r["gated"]),
                   statuses=http, fingerprints=fingerprints, by_probe=per_probe, **counts,
                   association_rate=rate, loss_rate=lost/(n+lost), timeline_rows=len(observations))
    summary.update(missing=lost, duplicates=counts["duplicates"])
    assert not any(counts[k] for k in ("mismatches","unexpected","kernel_drops","not_captured","missing","duplicates")), summary
    assert summary["requests"] == 1000 and rate >= .95 and len(fingerprints) == 2, summary
    assert http == {"200":980,"408":10,"500":10}, summary
    assert counts["unknown"] and all(c["unknown"] > 0 for c in per_probe.values())
    if version == 2:
        summary["thread_spread"] = thread_spread(request_threads, summary["requests"])
        expected_unknown = sum(r["mode"] == "unknown" for rec in records if rec["gated"] for r in rec["receipts"])
        assert summary["thread_spread"]["unknown_requests"] == expected_unknown
    reference = next(r for r in records[0]["receipts"] if r["mode"] == "slow")
    summary["slow_receipt"] = dict(request_id=reference["context"], http_status=reference["status"],
                                   query_fingerprint=FINGERPRINTS[reference["sequence"] % 2], sequence=reference["sequence"])
    return summary, [row for _, row in sorted(observations, key=lambda pair: pair[0])]


def run(live):
    records = []
    for f in live.fields:
        live.cli("resolve", request=f)
    started = int(time.time())
    for i in range(10):
        requests = [(n, {0:"unknown", 1:"slow", 2:"sync_slow", 3:"error", 4:"cancel"}.get(n%100, "ok"))
                    for n in range(i*100+1, i*100+101)]
        rec = capture(live, i, PROBES[:-1], requests, True)
        emit(rec)
        records.append(rec)
        print("WEB_BATCH", i, {p: (s["reason"],s["captured"],s["dropped"]) for p,s in rec["sessions"].items()}, flush=True)
    focus = capture(live, "lifecycle", ("future",), [(1001,"slow"),(1002,"cancel")], False)
    emit(focus)
    records.append(focus)
    summary, _ = check(records)
    live.agent_output.seek(0)
    output = live.agent_output.read()
    scan(output)
    audits = {}
    for p in live.root.glob("*.jsonl*"):
        content = p.read_bytes()
        scan(content)
        audits[p.name] = [json.loads(line) for line in content.splitlines()]
    assert audits.get("audit.jsonl")
    summary.update(peak_concurrent=get_number(live,"/peak"), fixture_drops=get_number(live,"/drops"),
                   transport="TLS + HTTP/2, one multiplexed connection per batch", started_at=started, agent_output_bytes=len(output),
                   span_id_source="(agent session_id << 8) | first event ordinal for request, or event ordinal if unknown")
    assert summary["peak_concurrent"] >= 100 and summary["fixture_drops"] == 0
    emit(dict(audits=audits, agent_output=output.decode(), summary=summary))
    print("WEB_TRUTH", encode(summary).decode(), flush=True)


def export(serial, directory):
    opener = gzip.open if serial.suffix == ".gz" else open
    with opener(serial,"rt") as f:
        lines = f.read().splitlines()
    assert "ALD_GUEST_EXIT=0" in lines
    records, parts = [], []
    for line in lines:
        if line.startswith("WEB_DATA "):
            parts.append(line.split()[1])
        elif line == "WEB_END":
            records.append(json.loads(gzip.decompress(base64.b64decode("".join(parts), validate=True))))
            parts.clear()
    assert not parts
    audit = records.pop()
    scan(encode(audit))
    summary, rows = check(records)
    assert all(audit["summary"][k] == v for k,v in summary.items())
    directory.mkdir(parents=True,exist_ok=True)
    timeline = b"".join(encode(row)+b"\n" for row in rows)
    (directory/"agent-timeline.jsonl").write_bytes(timeline)
    (directory/"agent-observations.jsonl.gz").write_bytes(gzip.compress(b"".join(encode(r)+b"\n" for r in records+[audit]),mtime=0))
    (directory/"kernel-truth.json").write_text(json.dumps(dict(audit["summary"],timeline_sha256=hashlib.sha256(timeline).hexdigest()),indent=2)+"\n")


if __name__ == "__main__":
    export(Path(sys.argv[1]), Path(sys.argv[2]))
