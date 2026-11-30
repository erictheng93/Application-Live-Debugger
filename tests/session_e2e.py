"""Phase 1 functional release checks, executed inside the disposable 6.6 VM."""

import json
import os
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import select
import signal
import subprocess
import time

from live import ACTOR, CANARY, ENTRY, LOCAL, RETURN, Live, unprivileged


def bpf_objects():
    return {
        kind: {
            item["id"]
            for item in json.loads(
                subprocess.check_output(["bpftool", "-j", kind, "show"])
            )
        }
        for kind in ("map", "link", "prog")
    }


def await_cleanup(baseline, seconds):
    start = time.monotonic()
    while bpf_objects() != baseline:
        if time.monotonic() - start > seconds:
            raise AssertionError("BPF objects still live")
        time.sleep(0.02)
    return time.monotonic() - start


class Mcp:
    def __init__(self, live):
        self.process = subprocess.Popen(
            ["./ald-mcp"],
            env=live.env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            **unprivileged(ACTOR),
        )
        self.seq = 0
        self.request(
            "initialize",
            {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "acceptance", "version": "1"},
            },
        )
        self.send({"method": "notifications/initialized"})

    def send(self, message):
        self.process.stdin.write(
            json.dumps({"jsonrpc": "2.0", **message}).encode() + b"\n"
        )
        self.process.stdin.flush()

    def request(self, method, params):
        self.seq += 1
        self.send({"id": self.seq, "method": method, "params": params})
        deadline = time.monotonic() + 15
        while select.select(
            [self.process.stdout], [], [], max(0, deadline - time.monotonic())
        )[0]:
            data = self.process.stdout.readline()
            assert data and CANARY.encode() not in data
            message = json.loads(data)
            if message.get("id") == self.seq:
                return message
        raise TimeoutError(method)

    def tool(self, name, params):
        reply = self.request("tools/call", {"name": name, "arguments": params})
        return json.loads(reply["result"]["content"][0]["text"])

    def close(self):
        self.process.stdin.close()
        self.process.wait(timeout=5)


def check_types():
    names = (
        "i8",
        "i16",
        "i32",
        "i64",
        "isize",
        "u8",
        "u16",
        "u32",
        "u64",
        "usize",
        "bool",
        "text",
    )
    fields = [{**ENTRY, "function": f"observe_{t}", "variable": "value"} for t in names]
    with Live(
        fixture="./ald-types", fields=fields, public_strings={"value": ["ready"]}
    ) as live:
        for name, field in zip(names, fields):
            events = 4 if name == "text" else 1
            session = live.inspect(field, count=events)
            for i in range(events):
                live.hit(i)
            report = live.wait(session)
            values = [e["result"] for e in report["events"]]
            if name == "text":
                mcp = Mcp(live)
                assert (
                    mcp.tool("session_status", {"session_id": session})["events"]
                    == report["events"]
                )
                mcp.close()
                assert values == [
                    {"status": "captured", "value": "ready"},
                    {"status": "redacted"},
                    {"status": "read_failed"},
                    {"status": "truncated"},
                ], values
            else:
                expected = (
                    False if name == "bool" else -50 if name.startswith("i") else 0
                )
                assert values == [{"status": "captured", "value": expected}], (
                    name,
                    values,
                )
            assert CANARY not in json.dumps(report)
        assert CANARY not in (live.root / "audit.jsonl").read_text()
    print(
        "All scalar widths and bounded C-string capture, redaction, invalid pointer, truncation passed"
    )


def run():
    with Live() as live:
        baseline = bpf_objects()
        base_fds = len(os.listdir(f"/proc/{live.agent.pid}/fd"))
        live.cli("inspect", request={**ENTRY, "variable": CANARY}, error="unauthorized")
        live.cli("inspect", request={**ENTRY, "address": 123}, error="invalid_request")
        live.cli(
            "inspect", request={**ENTRY, "max_events": 101}, error="quota_exceeded"
        )
        live.cli("register", "fixture", actor=1002, error="unauthorized")
        assert live.cli("resolve", request=LOCAL)["type"] == "i64"
        mcp = Mcp(live)
        rejected = mcp.request(
            "tools/call",
            {"name": "inspect_variable", "arguments": {**LOCAL, CANARY: True}},
        )
        assert "error" in rejected
        names = {
            tool["name"] for tool in mcp.request("tools/list", {})["result"]["tools"]
        }
        assert names == {"inspect_variable", "session_status", "cancel_session"}
        session = mcp.tool("inspect_variable", {**LOCAL, "max_events": 1})["session_id"]
        assert live.hit(44) == "44,-6,-99"
        result = live.wait(session)
        assert result["events"] and result["events"][0]["result"] == {
            "status": "captured",
            "value": -102,
        }, result
        assert mcp.tool("session_status", {"session_id": session})["probe_detached"]
        session = mcp.tool("inspect_variable", ENTRY)["session_id"]
        assert (
            mcp.tool("cancel_session", {"session_id": session})["status"] == "cancelled"
        )
        session = mcp.tool("inspect_variable", {**ENTRY, "duration_seconds": 2})[
            "session_id"
        ]
        mcp.close()
        assert live.wait(session, 4)["reason"] == "no_hits"
        print(
            "CLI + MCP Release local scalar, cancellation, disconnected TTL and authorization passed"
        )

        for field, expect in (
            (ENTRY, lambda i: i),
            (LOCAL, lambda i: (i - 50) * 17),
            (RETURN, lambda i: i * 17 - 847),
        ):
            session = live.inspect(field, count=100)
            for seq in range(100):
                live.hit(seq)
                time.sleep(0.005)
            result = live.wait(session)
            values = [e["result"].get("value") for e in result["events"]]
            assert (
                result["captured"] == 100
                and result["dropped"] == 0
                and values == [expect(i) for i in range(100)]
            ), result
            if field == RETURN:
                assert all(e["duration_ns"] > 0 for e in result["events"])
        print("Matched 300 real probe outputs against the fixture truth table")
        with ThreadPoolExecutor(max_workers=6) as pool:
            attempts = [pool.submit(live.inspect, ENTRY) for _ in range(6)]
            granted = []
            denied = 0
            for result in attempts:
                try:
                    granted.append(result.result())
                except RuntimeError as error:
                    assert "quota_exceeded" in str(error)
                    denied += 1
            assert len(granted) == 5 and denied == 1
            for session in granted:
                assert live.cli("cancel", session)["probe_detached"]
        print("Concurrent requests respected the five-probe per-process quota")
        session = live.inspect(ENTRY, ttl=30)
        start = time.monotonic()
        live.hit(4)
        time.sleep(max(0, 29 - (time.monotonic() - start)))
        live.hit(5)
        time.sleep(max(0, 30.15 - (time.monotonic() - start)))
        live.hit(6)
        report = live.wait(session, 1)
        elapsed = time.monotonic() - start
        assert report["status"] == "expired" and report["probe_detached"]
        assert [e["result"]["value"] for e in report["events"]] == [4, 5], report
        assert elapsed < 31, elapsed
        print(
            f"30s TTL excluded the post-expiry hit; detach observed at {elapsed:.3f}s"
        )
        longest = 0
        for i in range(100):
            session = live.inspect(ENTRY)
            begin = time.monotonic()
            assert live.cli("cancel", session)["probe_detached"]
            longest = max(longest, time.monotonic() - begin)
        cleanup = await_cleanup(baseline, 1)
        assert len(os.listdir(f"/proc/{live.agent.pid}/fd")) == base_fds
        print(
            f"100 attach/detach cycles, FD/link/map baseline restored, max cancel round-trip {longest:.4f}s, final visibility {cleanup:.4f}s"
        )
        assert CANARY not in (live.root / "audit.jsonl").read_text()
        session = live.inspect(ENTRY)
        live.fixture.kill()
        live.fixture.wait()
        assert live.wait(session)["status"] == "failed"
        await_cleanup(baseline, 1)
    with Live() as live:
        baseline = bpf_objects()
        live.inspect(ENTRY)
        live.agent.kill()
        live.agent.wait()
        delay = await_cleanup(baseline, 5)
        assert live.hit(3) == "3,-47,-796"
        print(f"Agent SIGKILL cleanup {delay:.4f}s, target remained responsive")
    with Live() as live:
        session = live.inspect(ENTRY)
        log = live.root / "audit.jsonl"
        log.rename(live.root / "audit.saved")
        log.mkdir()
        live.cli("cancel", session, error="audit_failed")
        state = live.cli("status", session)
        assert state["probe_detached"] and state["reason"] == "audit_failed"
        print("Authorized cancellation detached the probe during an audit storage fault")
    with Live() as live:
        baseline = bpf_objects()
        live.inspect(ENTRY)
        begin = time.monotonic()
        os.kill(live.agent.pid, signal.SIGSTOP)
        assert live.agent.wait(timeout=5) == -signal.SIGKILL
        await_cleanup(baseline, max(0, 5 - (time.monotonic() - begin)))
        print(
            f"Independent watchdog released a stopped agent in {time.monotonic() - begin:.4f}s"
        )


if __name__ == "__main__":
    run()
    check_types()
