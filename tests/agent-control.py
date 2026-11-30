"""Verify session control remains reachable while the privileged registry is busy."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import signal
import time

from live import ENTRY, LOCAL, Live


class MultiActor(Live):
    def start_agent(self):
        policy = json.loads(self.policy.read_text())
        policy["applications"].append({**policy["applications"][0], "application_id": "second",
                                      "actor_uid": 1002, "fields": []})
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
    active = live.inspect(ENTRY)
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
            if any(r["actor"] == 1002 and r["result"] == "unauthorized" and r["count"] >= 1 for r in rows):
                break
        time.sleep(0.05)
    else:
        raise AssertionError("denial audit was not rotated and flushed")
    assert before == journal.read_bytes()

    with journal.open("ab") as log:
        log.truncate(4 * 1024 * 1024)
    second = live.inspect(ENTRY)
    archived = live.root / "audit.previous.jsonl"
    assert archived.read_bytes().startswith(before)
    with journal.open("ab") as log:
        log.truncate(4 * 1024 * 1024 - 512 * 1024)
    live.cli("inspect", request=ENTRY, error="audit_failed")
    for session in (active, second):
        assert live.cli("cancel", session)["probe_detached"]
    assert archived.read_bytes().startswith(before)
    archived.rename(live.root / "archived-by-operator")
    assert live.cli("cancel", live.inspect(ENTRY))["probe_detached"]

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
        records = [json.loads(row)["record"] for row in
                   (live.root / "audit.jsonl").read_text().splitlines()]
        assert any(row.get("actor") == 1000 and row["detail"].get("action") == "cancel"
                   for row in records)
        check_audit_retention(live)
    print("Denial rotation preserved operation receipts, protected archival space allowed cancellation, and admission resumed after archival.")
    print("Authorized status and cancellation succeeded while a separate resolver was stopped.")


if __name__ == "__main__":
    main()
