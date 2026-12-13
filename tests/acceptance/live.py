"""Real guest fixture, unprivileged CLI and privileged agent shared by release checks."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

ACTOR = 1000
TARGET = 1001
CANARY = "test-private-field-canary-810f30"
ENTRY = {"application_id": "fixture", "function": "fixture_quantity", "variable": "sequence",
         "location": {"kind": "function_entry"}}
LOCAL = {"application_id": "fixture", "function": "calculate_total", "variable": "subtotal",
         "location": {"kind": "source_line", "line": 15}}
RETURN = {"application_id": "fixture", "function": "calculate_total", "variable": "$return",
          "location": {"kind": "function_return"}}


def unprivileged(uid):
    return {"user": uid, "group": uid, "extra_groups": []}


class Live:
    canaries = (CANARY,)
    agent_output = None
    registration_error = None

    def __init__(self, sample=100, fixture="./ald-fixture", fields=None, public_strings=None, fixture_args=()):
        self.sample = sample
        self.fixture_args = fixture_args
        self.binary = fixture
        self.fields = [ENTRY, LOCAL, RETURN] if fields is None else fields
        self.public_strings = [] if public_strings is None else public_strings

    def __enter__(self):
        self.tmp = tempfile.TemporaryDirectory(dir="/run")
        self.root = Path(self.tmp.name)
        self.root.chmod(0o755)
        self.env = {**os.environ, "ALD_SOCKET": str(self.root / "agent.sock")}
        self.fixture = subprocess.Popen([self.binary, *self.fixture_args], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        **unprivileged(TARGET))
        self.agent = None
        try:
            self.check_ready()
            artifact = json.loads(subprocess.check_output(["./ald-artifact", "--identity", self.binary]))
            approval = {
                "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                "pid": self.fixture.pid,
                "uid": TARGET,
                "start_time_ticks": int(Path(f"/proc/{self.fixture.pid}/stat").read_text().rsplit(")", 1)[1].split()[19]),
                "artifact": artifact,
            }
            evidence = Path(self.binary + ".ald-build.json")
            if evidence.exists():
                approval["build_evidence"] = json.loads(evidence.read_text())
            application = {"application_id": "fixture", "actor_uid": ACTOR, "approval": approval,
                           "fields": self.fields, "sample_percent": self.sample, "public_strings":self.public_strings}
            policy = {"version": 1, "policy_id": "acceptance", "applications": [application]}
            self.policy = self.root / "policy.json"
            self.policy.write_text(json.dumps(policy))
            self.policy.chmod(0o600)
            self.start_agent()
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def check_ready(self):
        if self.hit(0) != "0,-50,-847":
            raise RuntimeError("fixture did not reach its request loop")

    @staticmethod
    def valid_response(n, actual):
        return actual == f"{n},{n - 50},{17 * n - 847}"

    @staticmethod
    def valid_sample(value, count):
        return 0 <= value < count

    def start_agent(self):
        self.agent = subprocess.Popen(["./ald-agent", self.policy, "./ald-ebpf", self.root], env=self.env,
                                      stdout=self.agent_output, stderr=self.agent_output)
        deadline = time.monotonic() + 10
        while not (self.root / "agent.sock").is_socket():
            if self.agent.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError("agent startup failed")
            time.sleep(0.02)
        self.cli("register", "fixture", error=self.registration_error)

    def __exit__(self, *_):
        for proc in (self.agent, self.fixture):
            if proc is not None and proc.poll() is None:
                proc.kill()
                proc.wait()
        self.tmp.cleanup()

    def cli(self, *args, request=None, error=None, actor=ACTOR):
        proc = subprocess.run(["./ald", *map(str, args)], env=self.env, input=json.dumps(request),
                              text=True, capture_output=True, timeout=15, **unprivileged(actor))
        if any(secret in proc.stdout + proc.stderr for secret in self.canaries):
            raise RuntimeError("CLI disclosed canary")
        if error is not None:
            if proc.returncode == 0 or proc.stderr.strip() != error or proc.stdout:
                raise RuntimeError(f"unexpected rejection for {args}: {proc!r}")
            return
        if proc.returncode:
            # A dead agent is the usual cause of agent_unavailable; its exit status says how it died.
            raise RuntimeError(f"CLI {args} failed: {proc.stderr.strip()} (agent exit status {self.agent.poll()})")
        return json.loads(proc.stdout)

    def hit(self, n):
        self.fixture.stdin.write(f"{n}\n".encode())
        self.fixture.stdin.flush()
        return self.fixture.stdout.readline().decode().strip()

    def inspect(self, field, count=100, ttl=30):
        return self.cli("inspect", request={**field, "max_events": count, "duration_seconds": ttl})["session_id"]

    def wait(self, session, timeout=3):
        deadline = time.monotonic() + timeout
        while True:
            status = self.cli("status", session)
            if status["probe_detached"]:
                return status
            if time.monotonic() > deadline:
                raise RuntimeError(f"session remained attached: {status}")
            time.sleep(0.02)
