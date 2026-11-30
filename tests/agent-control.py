"""Verify session control remains reachable while the privileged registry is busy."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import signal
import time

from live import ENTRY, LOCAL, RETURN, Live

SECOND = {**ENTRY, "application_id": "second"}


class MultiActor(Live):
    def start_agent(self):
        policy = json.loads(self.policy.read_text())
        policy["applications"][0]["approval_ref"] = "CHG-0001"
        policy["applications"].append({**policy["applications"][0], "application_id": "second",
                                      "actor_uid": 1002, "fields": [SECOND],
                                      "approval_ref": "CHG-0002"})
        self.policy.write_text(json.dumps(policy))
        super().start_agent()


def stop_parser(agent_pid):
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        for path in Path("/proc").glob("[0-9]*/cmdline"):
            try:
                if b"--resolve-worker" not in path.read_bytes().split(b"\0"):
                    continue
                status = (path.parent / "status").read_text()
                if f"PPid:\t{agent_pid}\n" not in status:
                    continue
                pid = int(path.parent.name)
                os.kill(pid, signal.SIGSTOP)
                while time.monotonic() < deadline:
                    if "\nState:\tT" in (path.parent / "status").read_text():
                        return pid
            except (FileNotFoundError, ProcessLookupError):
                continue
    raise AssertionError("could not suspend the confined parser")


def check_audit_retention(live):
    # Pre-size root-owned synthetic logs at their boundaries so this test needs
    # a single real denial and two normal capture requests.
    active = live.inspect(ENTRY, 1)
    journal = live.root / "audit.jsonl"
    with (live.root / "denials.jsonl").open("ab") as denials:
        os.fchmod(denials.fileno(), 0o600)
        denials.truncate(4 * 1024 * 1024)
    before = journal.read_bytes()
    live.cli("status", active, actor=1002, error="unauthorized")
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if (live.root / "denials.previous.jsonl").exists():
            try:
                rows = [entry for line in (live.root / "denials.jsonl").read_text().splitlines()
                        for entry in json.loads(line)["record"]["denials"]]
            except (FileNotFoundError, json.JSONDecodeError):
                rows = []
            if any(r["actor"] == 1002 and r["operation"] == "status" and r["result"] == "unauthorized"
                   and r["count"] >= 1 for r in rows):
                break
        time.sleep(0.05)
    else:
        raise AssertionError("denial audit was not rotated and flushed")
    assert before == journal.read_bytes()

    with journal.open("ab") as log:
        log.truncate(4 * 1024 * 1024)
    second = live.inspect(ENTRY, 1)
    archived = live.root / "audit.previous.jsonl"
    assert archived.read_bytes().startswith(before)
    with journal.open("ab") as log:
        log.truncate(4 * 1024 * 1024 - 512 * 1024)
    live.cli("inspect", request={**ENTRY, "max_events": 1}, error="audit_failed")
    for session in (active, second):
        assert live.cli("cancel", session)["probe_detached"]
    assert archived.read_bytes().startswith(before)
    archived.rename(live.root / "archived-by-operator")
    assert live.cli("cancel", live.inspect(ENTRY))["probe_detached"]


def check_audit_share(live):
    # While the archive waits, two actors each get (4 MiB - 2 x 512 KiB) / 2 admission bytes.
    # A restart recharges actor 1000 from the journal, leaving room for its register only.
    share = (4 * 1024 * 1024 - 2 * 512 * 1024) // 2
    live.agent.kill()
    live.agent.wait()
    (live.root / "agent.sock").unlink(missing_ok=True)
    (live.root / "audit.previous.jsonl").write_bytes(b"")
    journal = live.root / "audit.jsonl"
    filler = json.dumps({"time": 1, "record": {"actor": 1000, "detail": {"action": "register"}}}) + "\n"
    rows = (share - 2048) // len(filler)
    journal.write_text(filler * rows)
    os.chmod(journal, 0o600)
    Live.start_agent(live)
    live.cli("inspect", request={**ENTRY, "max_events": 1}, error="quota_exceeded")
    live.cli("register", "second", actor=1002)
    other = live.cli("inspect", request={**SECOND, "max_events": 1}, actor=1002)["session_id"]
    assert live.cli("cancel", other, actor=1002)["probe_detached"]
    records = [json.loads(r)["record"] for r in journal.read_text().splitlines()[rows:]]
    assert [r["detail"]["action"] for r in records if r["actor"] == 1002] == ["register", "attach", "cancel"], records
    assert not any(r["actor"] == 1000 and r["detail"]["action"] == "attach" for r in records), records
    print("An actor that spent its audit share was refused while another actor attached and was recorded")


def check_cross_actor(live):
    live.cli("register", "second", actor=1002)
    live.cli("register", "second", error="unauthorized")
    live.cli("inspect", request=ENTRY, actor=1002, error="unauthorized")
    live.cli("inspect", request=SECOND, error="unauthorized")
    live.cli("resolve", request=ENTRY, actor=1002, error="unauthorized")
    # Two actors share one PID's five-probe quota under concurrent admission.
    requests = [(1000, ENTRY)] * 4 + [(1002, SECOND)] * 4
    def attempt(item):
        actor, field = item
        try:
            return actor, live.cli("inspect", request={**field, "max_events": 1}, actor=actor)["session_id"]
        except RuntimeError as error:
            assert "quota_exceeded" in str(error), error
            return actor, None
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(attempt, requests))
    granted = [(a, s) for a, s in results if s is not None]
    assert len(granted) == 5, results
    for actor, session in granted:
        assert live.cli("cancel", session, actor=actor)["probe_detached"]
    print("Cross-application access was refused and two actors could not exceed one process quota")


def check_audit_fields(live):
    rows = [json.loads(r)["record"] for r in (live.root / "audit.jsonl").read_text().splitlines()]
    attach = [r for r in rows if r["detail"].get("action") == "attach"]
    assert attach and all(r["detail"]["stage"] == "validated" for r in attach), attach
    approval = attach[0]["detail"]["approval"]
    for key in ("session_id", "approval_ref", "pid", "start_time_ticks", "boot_id", "target_uid",
                "build_id", "sha256", "function", "variable", "location", "policy", "actor"):
        assert approval.get(key) is not None, (key, approval)
    stops = [r["detail"] for r in rows if r["detail"].get("action") in ("stop", "cancel")]
    assert stops and all("not_captured" in d and "reason" in d for d in stops), stops
    assert all(r.get("time") for r in map(json.loads, (live.root / "audit.jsonl").read_text().splitlines()))
    print("Audit rows carry actor, approval reference, target identity, field, policy, time and result")


def main():
    with MultiActor() as live, ThreadPoolExecutor(max_workers=1) as pool:
        session = live.inspect(ENTRY)
        pending = pool.submit(live.cli, "resolve", request=LOCAL)
        parser = stop_parser(live.agent.pid)
        try:
            live.cli("status", session, actor=1002, error="unauthorized")
            live.cli("cancel", session, actor=1002, error="unauthorized")
            assert live.cli("status", session)["status"] == "active"
            cancelled = live.cli("cancel", session)
            assert cancelled["status"] == "cancelled" and cancelled["probe_detached"]
            assert not pending.done()
            assert "\nState:\tT" in Path(f"/proc/{parser}/status").read_text()
        finally:
            os.kill(parser, signal.SIGCONT)
        assert pending.result(timeout=10)["status"] == "available"
        # Left stopped, the real worker is killed and reaped at the agent's wall-clock limit.
        started = time.monotonic()
        pending = pool.submit(live.cli, "resolve", request=RETURN, error="resolver_limit")
        parser = stop_parser(live.agent.pid)
        pending.result(timeout=15)
        assert time.monotonic() - started < 10 and not Path(f"/proc/{parser}").exists()
        records = [json.loads(row)["record"] for row in
                   (live.root / "audit.jsonl").read_text().splitlines()]
        assert any(row.get("actor") == 1000 and row["detail"].get("action") == "cancel"
                   for row in records)
        check_cross_actor(live)
        check_audit_fields(live)
        check_audit_retention(live)
        check_audit_share(live)
    print("Denial rotation preserved operation receipts, protected archival space allowed cancellation, and admission resumed after archival.")
    print("Authorized status and cancellation succeeded while a separate resolver was stopped.")


if __name__ == "__main__":
    main()
