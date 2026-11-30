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


def detached(live, sessions, reason):
    for session in sessions:
        report = live.wait(session)
        assert report["reason"] == reason and report["probe_detached"], report
        assert report["captured"] == report["dropped"] == 0, report


with Limited(fixture="./protection-fixture", fields=[ENTRY]) as live:
    marker = live.root / "capture.disabled"
    pair = [live.inspect(ENTRY), live.inspect(ENTRY)]
    assert subprocess.run(["touch", marker], **unprivileged(ACTOR)).returncode != 0
    marker.touch()
    detached(live, pair, "emergency_disabled")
    live.cli("inspect", request=ENTRY, error="emergency_disabled")
    restart(live)
    live.cli("inspect", request=ENTRY, error="emergency_disabled")
    marker.unlink()
    pair = [live.inspect(ENTRY), live.inspect(ENTRY)]
    time.sleep(0.7)
    assert all(live.cli("status", s)["status"] == "active" for s in pair)
    live.fixture.stdin.write(b"burn\n")
    live.fixture.stdin.flush()
    detached(live, pair, "performance_limit")
    assert live.fixture.stdout.readline().strip() == b"done"
    live.cli("inspect", request=ENTRY, error="performance_limit")
    restart(live)
    resumed = live.inspect(ENTRY, count=1)
    assert live.hit(1) == "1,-49,-830"
    report = live.wait(resumed)
    assert report["reason"] == "event_budget" and report["captured"] == 1, report
    print("SEC-06 emergency switch, restart persistence, CPU limit and PID latch passed")
