"""Exercise the administrator switch and sustained CPU stop on real idle probes."""
import json
import subprocess
import time

from live import ACTOR, ENTRY, Live, unprivileged


class Limited(Live):
    def start_agent(self):
        policy = json.loads(self.policy.read_text())
        policy["applications"][0]["max_target_cpu_percent"] = 10
        self.policy.write_text(json.dumps(policy))
        super().start_agent()


def restart(live):
    live.agent.kill()
    live.agent.wait()
    (live.root / "agent.sock").unlink(missing_ok=True)
    live.start_agent()


def links():
    return {l["id"] for l in json.loads(subprocess.check_output(["bpftool", "-j", "link", "show"]))}


def detached(live, sessions, reason, captured=0, since=None):
    pending = set(sessions)
    while pending:
        for session in list(pending):
            report = live.cli("status", session)
            if report["probe_detached"]:
                assert report["reason"] == reason, report
                # None: events hit before the stop must be in the report, however many.
                assert (report["captured"] > 0 if captured is None else report["captured"] == captured), report
                assert report["dropped"] == 0, report
                pending.discard(session)
        if since is not None:
            # NFR-02: detach within 1 s of the stop condition.
            assert time.monotonic() - since <= 1, (reason, time.monotonic() - since)
        elif pending:
            time.sleep(0.02)


with Limited(fixture="./protection-fixture", fields=[ENTRY]) as live:
    marker = live.root / "capture.disabled"
    baseline = links()
    pair = [live.inspect(ENTRY, 50), live.inspect(ENTRY, 50)]
    assert subprocess.run(["touch", marker], **unprivileged(ACTOR)).returncode != 0
    # Sessions with hits stop too, not only idle ones.
    assert live.hit(1) == "1,-49,-830"
    time.sleep(0.5)
    begin = time.monotonic()
    marker.touch()
    detached(live, pair, "emergency_disabled", captured=1, since=begin)
    print(f"Emergency switch detached sessions with hits in {time.monotonic() - begin:.3f}s")
    assert links() == baseline
    live.cli("inspect", request=ENTRY, error="emergency_disabled")
    restart(live)
    live.cli("inspect", request=ENTRY, error="emergency_disabled")
    marker.unlink()
    pair = [live.inspect(ENTRY, 50), live.inspect(ENTRY, 50)]
    time.sleep(0.7)
    assert all(live.cli("status", s)["status"] == "active" for s in pair)
    live.fixture.stdin.write(b"burn\n")
    live.fixture.stdin.flush()
    detached(live, pair, "performance_limit", captured=None)
    assert links() == baseline
    assert live.fixture.stdout.readline().strip() == b"done"
    live.cli("inspect", request=ENTRY, error="performance_limit")
    restart(live)
    resumed = live.inspect(ENTRY, count=1)
    assert live.hit(1) == "1,-49,-830"
    report = live.wait(resumed)
    assert report["reason"] == "event_budget" and report["captured"] == 1, report
    print("SEC-06 emergency switch, restart persistence, CPU limit and PID latch passed")
