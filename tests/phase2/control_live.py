"""Exercise the HTTP control plane, parser sandbox and Aya agent in the Linux guest."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request


def prepare_identity(payload):
    # The private key stays outside the guest payload.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "control-plane"))
    from test_api import token

    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        subprocess.run(["openssl", "genrsa", "-out", tmp / "key.pem", "2048"], check=True, capture_output=True)
        subprocess.run(["openssl", "rsa", "-in", tmp / "key.pem", "-pubout", "-out", payload / "pub.pem"],
                       check=True, capture_output=True)
        (payload / "access-token").write_text(token(tmp, "alice", exp=int(time.time()) + 3600))


def run():
    from live import ACTOR, LOCAL, Live, unprivileged

    source = Path("synchronous.rs").read_bytes()
    access_token = Path("access-token").read_text()
    with Live(fields=[LOCAL]) as live:
        app = json.loads(live.policy.read_text())["applications"][0]["approval"]
        data = live.root / "api"
        data.mkdir(mode=0o700)
        os.chown(data, ACTOR, ACTOR)
        config = live.root / "api.json"
        config.write_text(json.dumps({
            "issuer": "fixture-idp", "audience": "ald-api", "public_key": "/work/pub.pem",
            "database": str(data / "store.sqlite"), "symbol_directory": str(data),
            "artifact_tool": "/work/ald-artifact", "dashboard": "/work/dashboard",
            "actors": {"alice": {"role": "admin", "applications": ["fixture"]}},
            "applications": {"fixture": {
                **{k: app[k] for k in ("pid", "boot_id", "start_time_ticks")}, **app["artifact"],
                "source": "/work/synchronous.rs", "source_sha256": hashlib.sha256(source).hexdigest(),
                "source_revision": "fixture-build", "approver": "fixture-owner", "fields": [LOCAL]
            }}
        }))
        config.chmod(0o644)
        address = "127.0.0.1:8666"

        def request(path, *, method="GET", body=None, content_type="application/json"):
            if isinstance(body, dict):
                body = json.dumps(body).encode()
            req = urllib.request.Request(f"http://{address}/api/v1" + path, method=method, data=body,
                                         headers={"Content-Type": content_type, "Authorization": "Bearer " + access_token})
            try:
                with urllib.request.urlopen(req, timeout=30) as response:
                    if response.headers.get_content_type() == "text/event-stream":
                        return response.read().decode()
                    return json.load(response)
            except urllib.error.HTTPError as exc:
                raise AssertionError((method, path, exc.code, exc.read().decode())) from exc

        with subprocess.Popen(["./ald-control-plane", config], **unprivileged(ACTOR),
                              env=dict(live.env, ALD_HTTP_LISTEN=address)) as api:
            try:
                deadline = time.monotonic() + 15
                while True:
                    try:
                        assert request("/me") == {"actor": "alice", "role": "admin"}
                        break
                    except urllib.error.URLError:
                        assert api.poll() is None and time.monotonic() < deadline
                        time.sleep(.05)

                status_file = Path(f"/proc/{api.pid}/status").read_text().splitlines()
                for name in ("CapPrm:", "CapEff:", "CapAmb:"):
                    assert int(next(line.split()[1] for line in status_file if line.startswith(name)), 16) == 0
                registry = request("/symbols/fixture", method="POST", body=Path("ald-fixture").read_bytes(),
                                   content_type="application/octet-stream")
                assert registry["registered"] and registry["sha256"] == app["artifact"]["sha256"]
                assert registry["build_id"] == app["artifact"]["build_id"]
                assert request("/source/fixture")["source"].encode() == source
                assert request("/probes/resolve", method="POST", body=LOCAL)["status"] == "available"
                session = request("/sessions", method="POST", body=dict(LOCAL, duration_seconds=30, max_events=1))
                assert session["status"] == "active", session
                sequence = 73
                truth = live.hit(sequence).split(",")
                assert truth == ["73", "23", "394"], truth
                path = f"/sessions/{session['session_id']}"
                sse = request(path + "/events")
                rows = []
                for frame in sse.strip().split("\n\n"):
                    items = dict(line.split(": ", 1) for line in frame.splitlines() if ": " in line)
                    if "data" in items:
                        rows.append((int(items["id"]), items["event"], json.loads(items["data"])))
                assert [(seq, kind) for seq, kind, _ in rows] == [(1, "capture"), (2, "status")], rows
                captured, end = rows[0][2], rows[1][2]
                assert captured["result"] == {"status": "captured", "value": int(truth[2]) - 3}, captured
                assert captured["build_id"] == registry["build_id"] and captured["location"] == LOCAL["location"]
                assert end["status"] == "completed" and end["probe_detached"] and end["reason"] == "event_budget", end
                assert end["dropped"] == 0
                assert request(path)["events"] == [captured]
                audit = request("/audit?actor=alice&target=fixture")
                assert {r["action"] for r in audit} == {"symbols", "attach", "stop"}
                print("CONTROL_LIVE " + json.dumps({
                    "actor_uid": ACTOR, "path": "REST → Unix socket → Aya → SSE", "captured": captured["result"]["value"],
                    "expected": 391, "line": 15, "source_sha256": hashlib.sha256(source).hexdigest(),
                    "artifact": app["artifact"], "session_id": session["session_id"], "dropped": end["dropped"],
                    "probe_detached": end["probe_detached"]
                }))
            finally:
                api.terminate()


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--prepare":
        prepare_identity(Path(sys.argv[2]))
    else:
        run()
