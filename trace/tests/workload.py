# /// script
# requires-python = ">=3.11"
# dependencies = ["httpx[http2]==0.28.1"]
# ///
"""Run with DATABASE_URL set and a prebuilt ald-trace binary."""
import asyncio
import collections
import json
import os
import pathlib
import shutil
import ssl
import subprocess
import sys
import tempfile
import time

import httpx


async def measure(url, cert, events):
    owners = {}
    modes = {}
    fingerprints = {}
    contexts = set()
    statuses = collections.Counter()
    async with httpx.AsyncClient(http2=True, verify=ssl.create_default_context(cafile=cert),
                                 limits=httpx.Limits(max_connections=1), timeout=90, trust_env=False) as client:
        assert (await client.get(url + "/peak")).http_version == "HTTP/2"

        async def issue(i):
            mode = "slow" if i <= 150 else ("unknown", "cancel", "error", "slow")[i % 4] if i % 31 == 0 else "ok"
            if i > 150 and i % 113 == 0:
                mode = "sync_slow"
            response = await client.get(f"{url}/request/{i}/{mode}", headers={"x-fixture-canary": "private-header-canary"})
            expected = {"cancel": 408, "error": 500}.get(mode, 200)
            assert response.http_version == "HTTP/2" and response.status_code == expected, (i, response)
            statuses[expected] += 1
            context, *spans = response.json()
            assert context > 0 and context not in contexts
            contexts.add(context)
            for op, span in zip(("http", "sync", "future", "sql"), spans, strict=True):
                assert span > 0 and span not in owners
                owners[span] = (None if mode == "unknown" else context, op, expected)
                modes[span] = mode
                fingerprints[span] = "pg_sleep_octet_length_v1" if i % 2 == 0 else "pg_sleep_length_v1"

        for start in range(1, 1001, 200):
            await asyncio.gather(*(issue(i) for i in range(start, min(1001, start + 200))))
        drops = int((await client.get(url + "/drops")).text)
        peak = int((await client.get(url + "/peak")).text)
    assert peak >= 100 and drops == 0, (peak, drops)
    deadline = time.monotonic() + 5
    while True:
        raw = events.read_bytes()
        if raw.endswith(b"\n") and raw.count(b'"operation":"http","phase":"end"') == 1000:
            break
        assert time.monotonic() < deadline
        await asyncio.sleep(.05)
    assert all(canary not in raw for canary in [b"private-header-canary", b"phase2-private-sql-canary", b"SELECT "])
    mismatches = 0
    seen = collections.defaultdict(list)
    counts = collections.Counter()
    for line in raw.splitlines():
        row = json.loads(line)
        span = row["span_id"]
        request, op, status = owners[span]
        mismatches += (request, op) != (row["request_id"], row["operation"])
        seen[span].append(row["phase"])
        counts["unknown" if request is None else "associated"] += 1
        if op == "http" and row["phase"] == "end":
            assert status == row["http_status"]
        if op == "sync" and modes[span] == "sync_slow" and row["phase"] == "end":
            assert row["elapsed_us"] >= 8000
        if op == "sql":
            assert row["query_fingerprint"] == (fingerprints[span] if row["phase"] == "end" else None)
            if modes[span] == "slow" and row["phase"] == "end":
                assert row["elapsed_us"] >= 75000
    assert set(seen) == set(owners)
    for span, phases in seen.items():
        _, op, _ = owners[span]
        end = "cancel" if modes[span] == "cancel" and op in ("future", "sql") else "ready" if op == "future" else "end"
        assert phases[0] == "start" and phases[-1] == end
        if op == "future":
            assert set(phases[1:-1]) == {"poll"}
        else:
            assert len(phases) == 2
    assert mismatches == 0, mismatches
    rate = counts["associated"] / counts.total()
    assert rate >= .95
    print(json.dumps(dict(source="application fixture", requests=len(contexts), peak_concurrent=peak, statuses=statuses, **counts, association_rate=rate,
                          lost=drops, loss_rate=drops / (counts.total() + drops), cross_request_mismatches=mismatches, verified_spans=len(owners),
                          transport="TLS+HTTP/2, one connection"), indent=2))


with tempfile.TemporaryDirectory() as tmp:
    d = pathlib.Path(tmp)
    cert, key, events = (d / name for name in ("cert.pem", "key.pem", "metadata.jsonl"))
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1", "-out", cert,
                    "-keyout", key], check=True, stderr=subprocess.DEVNULL)
    with subprocess.Popen([sys.argv[1]], stdout=subprocess.PIPE, text=True,
                          env=dict(os.environ, PORT="0", ALD_TRACE_FILE=str(events), ALD_TLS_CERT=str(cert), ALD_TLS_KEY=str(key))) as server:
        try:
            address = server.stdout.readline().strip()
            assert address.startswith("127.0.0.1:"), address
            asyncio.run(measure("https://" + address, str(cert), events))
            if len(sys.argv) == 3:
                with pathlib.Path(sys.argv[2]).open("xb") as saved, events.open("rb") as source:
                    shutil.copyfileobj(source, saved)
        finally:
            server.terminate()
