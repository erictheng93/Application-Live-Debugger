"""Phase 1 functional release checks, executed inside the disposable 6.6 VM."""

import json
import os
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import select
import signal
import subprocess
import time

from live import ACTOR, CANARY, ENTRY, LOCAL, RETURN, Live as BaseLive, unprivileged


class Live(BaseLive):
    """Keep agent stderr so the canary scan covers it."""

    def start_agent(self):
        self.agent_log = self.root / "agent.stderr"
        with self.agent_log.open("ab") as log:
            self.agent = subprocess.Popen(
                ["./ald-agent", self.policy, "./ald-ebpf", self.root],
                env=self.env,
                stderr=log,
            )
        deadline = time.monotonic() + 10
        while not (self.root / "agent.sock").is_socket():
            if self.agent.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError("agent startup failed")
            time.sleep(0.02)
        self.cli("register", "fixture")

    def __exit__(self, *args):
        log = getattr(self, "agent_log", None)
        if log is not None and log.exists():
            assert CANARY.encode() not in log.read_bytes(), "agent stderr disclosed canary"
        super().__exit__(*args)


class DiscoveryLive(Live):
    def start_agent(self):
        policy = json.loads(self.policy.read_text())
        app, = policy["applications"]
        other = {"function": "observe_text", "variable": "value", "location": {"kind": "function_entry"}}
        policy["applications"].append({
            **app, "actor_uid": 1003, "application_id": "other", "adapter_version": 1,
            "fields": [{"application_id": "other", **other}],
            "public_strings": [{**other, "literals": [CANARY]}],
        })
        self.policy.write_text(json.dumps(policy))
        super().start_agent()


def raw_request(live, version):
    """Speak the wire protocol directly as the actor and return the agent's reply."""
    script = (
        "import json,socket,struct,sys;s=socket.socket(socket.AF_UNIX);s.connect(sys.argv[1]);"
        "b=json.dumps({'version':int(sys.argv[2]),'command':{'operation':'status',"
        "'arguments':{'session_id':1}}}).encode();s.sendall(struct.pack('>I',len(b))+b);"
        "n=struct.unpack('>I',s.recv(4,socket.MSG_WAITALL))[0];"
        "print(s.recv(n,socket.MSG_WAITALL).decode())"
    )
    out = subprocess.check_output(
        ["python3", "-c", script, str(live.root / "agent.sock"), str(version)],
        **unprivileged(ACTOR),
    )
    return json.loads(out)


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
    def __init__(self, live, actor=ACTOR):
        self.process = subprocess.Popen(
            ["./ald-mcp"],
            env=live.env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            **unprivileged(actor),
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

    def tool(self, name, params, error=None):
        reply = self.request("tools/call", {"name": name, "arguments": params})
        result = reply["result"]
        assert bool(result.get("isError")) == (error is not None), reply
        if error is not None:
            assert result["structuredContent"] == {"status": "error", "error": error}, reply
        return json.loads(result["content"][0]["text"])

    def close(self):
        self.process.stdin.close()
        self.process.wait(timeout=5)


def check_integer_boundaries(live, field, name):
    width = int(name[1:])
    mask = (1 << width) - 1
    if name.startswith("i"):
        half = 1 << (width - 1)
        values = [-half, -1, 0, half - 1]
        # The fixture subtracts 50 with wrapping arithmetic at the declared width.
        inputs = [(v + 50) & mask for v in values]
    else:
        values = inputs = [0, mask]
    for op, expected in (("<=", values[:-1]), (">", values[-1:])):
        session = live.inspect({**field, "condition": {"op": op, "value": 0}})
        for n in inputs:
            live.hit(n)
        report = live.cli("cancel", session)
        assert [e["result"]["value"] for e in report["events"]] == expected, (name, op, report)
        assert report["condition_unmatched"] == len(values) - len(expected)
        assert report["dropped"] == 0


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
    text = {**fields[-1]}
    del text["application_id"]
    with Live(
        fixture="./ald-types",
        fields=fields,
        public_strings=[{**text, "literals": ["ready"]}],
    ) as live:
        live.cli("resolve", request={**fields[-1], "condition": {"op": "==", "value": 0}}, error="unsupported_type")
        live.cli("inspect", request={**fields[-2], "condition": {"op": "==", "value": 1}}, error="invalid_request")
        session = live.inspect({**fields[-2], "condition": {"op": "<", "value": True}}, count=1)
        live.hit(1)
        live.hit(0)
        report = live.wait(session)
        assert report["condition_unmatched"] == 1 and report["events"][0]["result"]["value"] is False
        for name, field in zip(names, fields):
            if name[1:].isdigit():
                check_integer_boundaries(live, field, name)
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
                assert report["captured"] == 1, report
                assert report["not_captured"] == {
                    "read_failed": 1,
                    "redacted": 1,
                    "truncated": 1,
                    "unmatched_return": 0,
                }, report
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


def check_conditions():
    condition = {"op": "==", "value": 101}
    with Live() as live:
        session = live.inspect({**ENTRY, "condition": condition}, ttl=2)
        live.hit(0)
        expired = live.wait(session, 4)
        assert expired["reason"] == "ttl" and expired["condition_unmatched"] == 1, expired
        for command in ("inspect", "resolve"):
            for bad in ({"op": "?", "value": 1}, {**condition, "variable": "other"},
                        [condition, condition], {**condition, "value": True},
                        {**condition, "value": -1}, {**condition, "value": 2**32}):
                live.cli(command, request={**ENTRY, "condition": bad}, error="invalid_request")
            live.cli(command, request={**RETURN, "condition": condition}, error="unsupported_location")
            live.cli(command, request={**ENTRY, "variable": "other", "condition": condition}, error="unauthorized")
        session = live.inspect({**ENTRY, "condition": condition}, count=1)
        for i in range(102):
            live.hit(i)
        report = live.wait(session)
        assert (report["captured"], report["condition_unmatched"], report["dropped"]) == (1, 101, 0), report
        event, = report["events"]
        assert event["result"]["value"] == 101 and report["condition"] == condition
        rows = [json.loads(line)["record"]["detail"] for line in (live.root / "audit.jsonl").read_text().splitlines()]
        assert any(r["action"] == "attach" and r["approval"]["session_id"] == session
                   and r["approval"]["condition"] == condition for r in rows)
        print("FR-210 captured=1 condition_unmatched=101 dropped=0 and audit passed")
        for op, expected in (("==", [0]), ("!=", [-17, 17]), ("<", [-17]),
                             ("<=", [-17, 0]), (">", [17]), (">=", [0, 17])):
            session = live.inspect({**LOCAL, "condition": {"op": op, "value": 0}})
            for n in (49, 50, 51):
                live.hit(n)
            result = live.cli("cancel", session)
            assert [e["result"]["value"] for e in result["events"]] == expected, (op, result)
            assert result["condition_unmatched"] == 3 - len(expected)

        mcp = Mcp(live)
        for name in ("inspect_variable", "resolve_variable"):
            mcp.tool(name, {**ENTRY, "condition": {"op": ">", "value": 2**32}}, error="invalid_request")
        request = {**LOCAL, "condition": {"op": "<", "value": 0}, "max_events": 1}
        session = mcp.tool("inspect_variable", request)["session_id"]
        live.hit(50)
        live.hit(49)
        report = live.wait(session)
        assert report["events"][0]["result"]["value"] == -17 and report["condition_unmatched"] == 1
        mcp.close()


def run():
    with DiscoveryLive() as live:
        baseline = bpf_objects()
        base_fds = len(os.listdir(f"/proc/{live.agent.pid}/fd"))
        live.cli("inspect", request={**ENTRY, "variable": CANARY}, error="unauthorized")
        live.cli("inspect", request={**ENTRY, "address": 123}, error="invalid_request")
        live.cli(
            "inspect", request={**ENTRY, "max_events": 101}, error="quota_exceeded"
        )
        live.cli("register", "fixture", actor=1002, error="unauthorized")
        assert raw_request(live, 2) == {
            "version": 1,
            "response": {"status": "error", "result": "version_mismatch"},
        }
        assert raw_request(live, 1)["response"] == {
            "status": "error",
            "result": "unauthorized",
        }
        print("Agent rejected a request from another protocol version")
        assert live.cli("resolve", request=LOCAL)["type"] == "i64"
        mcp = Mcp(live)
        rejected = mcp.request(
            "tools/call",
            {"name": "inspect_variable", "arguments": {**LOCAL, CANARY: True}},
        )
        assert "error" in rejected
        tools = {
            tool["name"]: tool
            for tool in mcp.request("tools/list", {})["result"]["tools"]
        }
        assert set(tools) == {"list_approved_fields", "resolve_variable", "inspect_variable", "session_status", "cancel_session"}
        for name in ("list_approved_fields", "resolve_variable"):
            assert tools[name]["annotations"]["readOnlyHint"] is True
        expected = {"applications": [{
            "application_id": "fixture", "registered": True, "adapter_version": None,
            "fields": [{k: v for k, v in f.items() if k != "application_id"} for f in live.fields],
        }]}
        assert mcp.tool("list_approved_fields", {}) == live.cli("fields") == expected
        invalid = mcp.request("tools/call", {"name": "list_approved_fields", "arguments": {CANARY: True}})
        assert invalid["error"]["code"] == -32602
        other = Mcp(live, actor=1003)
        other_field = {"function": "observe_text", "variable": "value", "location": {"kind": "function_entry"}}
        assert other.tool("list_approved_fields", {}) == {"applications": [{
            "application_id": "other", "registered": False, "adapter_version": 1, "fields": [other_field],
        }]}
        other.tool("resolve_variable", {"application_id": "other", **other_field}, error="unregistered_target")
        other.tool("resolve_variable", LOCAL, error="unauthorized")
        other.close()
        resolved = mcp.tool("resolve_variable", LOCAL)
        assert resolved == live.cli("resolve", request=LOCAL)
        assert set(resolved) == {"status", "variable", "type", "location", "pc"}
        mcp.tool("resolve_variable", {**LOCAL, "variable": CANARY}, error="unauthorized")
        assert bpf_objects() == baseline
        assert all(json.loads(line)["record"]["detail"]["action"] == "register"
                   for line in (live.root / "audit.jsonl").read_text().splitlines())
        deadline = time.monotonic() + 5
        while True:
            denials = live.root / "denials.jsonl"
            rows = [row for line in denials.read_text().splitlines()
                    for row in json.loads(line)["record"]["denials"]] if denials.exists() else []
            seen = {(row["actor"], row["operation"], row["result"]) for row in rows}
            if {(1003, "resolve", "unregistered_target"), (ACTOR, "resolve", "unauthorized")} <= seen:
                break
            assert time.monotonic() < deadline, seen
            time.sleep(0.05)
        print("Five MCP tools, UID-scoped field lists, CLI resolve parity and audited refusals passed")
        schema = tools["inspect_variable"]["inputSchema"]["properties"]
        assert (schema["duration_seconds"]["minimum"], schema["duration_seconds"]["maximum"]) == (1, 30)
        assert (schema["max_events"]["minimum"], schema["max_events"]["maximum"]) == (1, 100)
        assert tools["inspect_variable"]["annotations"]["readOnlyHint"] is False
        assert tools["session_status"]["annotations"]["readOnlyHint"] is True
        assert tools["cancel_session"]["annotations"]["idempotentHint"] is True
        mcp.tool("inspect_variable", {**ENTRY, "variable": "quantity"}, error="unauthorized")
        session = mcp.tool("inspect_variable", {**LOCAL, "max_events": 1})["session_id"]
        assert live.hit(44) == "44,-6,-99"
        result = live.wait(session)
        assert result["events"] and result["events"][0]["result"] == {
            "status": "captured",
            "value": -102,
        }, result
        assert mcp.tool("session_status", {"session_id": session})["probe_detached"]
        session = mcp.tool("inspect_variable", ENTRY)["session_id"]
        cancelled = mcp.tool("cancel_session", {"session_id": session})
        assert cancelled["status"] == "cancelled" and cancelled["probe_detached"], cancelled
        assert cancelled["function"] == ENTRY["function"], cancelled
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
            attempts = [pool.submit(live.inspect, ENTRY, 1) for _ in range(6)]
            granted = []
            denied = 0
            for result in attempts:
                try:
                    granted.append(result.result())
                except RuntimeError as error:
                    assert "quota_exceeded" in str(error)
                    denied += 1
            assert len(granted) == 5 and denied == 1
            reader = Mcp(live)
            assert reader.tool("resolve_variable", LOCAL) == resolved
            reader.close()
            for session in granted:
                assert live.cli("cancel", session)["probe_detached"]
        print("Concurrent requests respected the five-probe per-process quota")
        # Each return session consumes two units, leaving one for an entry session.
        granted = [live.inspect(RETURN, 1), live.inspect(RETURN, 1), live.inspect(ENTRY, 1)]
        live.cli("inspect", request={**ENTRY, "max_events": 1}, error="quota_exceeded")
        live.cli("cancel", granted.pop())
        live.cli("inspect", request={**RETURN, "max_events": 1}, error="quota_exceeded")
        for session in granted:
            assert live.cli("cancel", session)["probe_detached"]
        print("Each return session consumed two units of the five-unit process quota")
        requested = time.monotonic()
        session = live.inspect(ENTRY, ttl=30)
        start = time.monotonic()
        live.hit(4)
        time.sleep(max(0, 29 - (time.monotonic() - start)))
        live.hit(5)
        time.sleep(max(0, 30.15 - (time.monotonic() - start)))
        live.hit(6)
        while not (report := live.cli("status", session))["probe_detached"]:
            assert time.monotonic() - requested < 32, report
            time.sleep(0.01)
        detached = time.monotonic()
        assert report["status"] == "expired" and report["reason"] == "ttl", report
        assert [e["result"]["value"] for e in report["events"]] == [4, 5], report
        # The BPF deadline is at least 30 s after the request was sent, so this
        # overstates nothing: it is an upper bound on expiry-to-detach latency.
        latency = detached - (requested + 30)
        assert latency <= 1, latency
        print(
            f"30s TTL excluded the post-expiry hit; detach confirmed {latency:.3f}s after the earliest possible expiry"
        )
        longest = 0
        for i in range(100):
            session = live.inspect(ENTRY)
            begin = time.monotonic()
            assert live.cli("cancel", session)["probe_detached"]
            longest = max(longest, time.monotonic() - begin)
        cleanup = await_cleanup(baseline, 1)
        assert longest <= 1, longest
        assert len(os.listdir(f"/proc/{live.agent.pid}/fd")) == base_fds
        print(
            f"100 attach/detach cycles, FD/link/map baseline restored, max cancel round-trip {longest:.4f}s, final visibility {cleanup:.4f}s"
        )
        assert CANARY not in (live.root / "audit.jsonl").read_text()
        session = live.inspect(ENTRY)
        live.fixture.kill()
        live.fixture.wait()
        killed = live.wait(session)
        assert killed["status"] == "failed" and killed["reason"] == "target_exited", killed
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
        session = live.inspect(ENTRY)
        children = {int(pid) for path in Path(f"/proc/{live.agent.pid}/task").glob("*/children")
                    for pid in path.read_text().split()}
        watchdog, = [pid for pid in children if b"--watchdog" in Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")]
        os.kill(watchdog, signal.SIGSTOP)
        os.kill(live.agent.pid, signal.SIGSTOP)
        try:
            time.sleep(4)
        finally:
            # Resume the observer first so it must allow the sender time to run.
            os.kill(watchdog, signal.SIGCONT)
            time.sleep(0.1)
            os.kill(live.agent.pid, signal.SIGCONT)
        time.sleep(0.6)
        assert live.cli("status", session)["status"] == "active"
        assert live.hit(3) == "3,-47,-796"
        print("Agent and active capture survived a shared 4s pause")
        begin = time.monotonic()
        os.kill(live.agent.pid, signal.SIGSTOP)
        assert live.agent.wait(timeout=5) == -signal.SIGKILL
        await_cleanup(baseline, max(0, 5 - (time.monotonic() - begin)))
        print(
            f"Independent watchdog released a stopped agent in {time.monotonic() - begin:.4f}s"
        )


if __name__ == "__main__":
    check_conditions()
    run()
    check_types()
