"""Real Web fixture and agent for Linux 6.6 functional and paired performance runs."""
import http.client
import json
import os
import ssl
import tempfile
import sys

from live import Live
from web_truth import run, PROBES, CANARIES
import benchmark

FIELD = dict(application_id="fixture", function="ald_http_v1", variable="measurement",
             location={"kind": "function_entry"})


class WebLive(Live):
    def check_ready(self):
        address = self.fixture.stdout.readline().decode().strip()
        host, port = address.split(":")
        assert host == "127.0.0.1"
        if cert := os.environ.get("ALD_TLS_CERT"):
            self.client = http.client.HTTPSConnection(host, int(port), timeout=15,
                                                      context=ssl.create_default_context(cafile=cert))
        else:
            self.client = http.client.HTTPConnection(host, int(port), timeout=15)
        assert self.valid_response(0, self.hit(0))

    def hit(self, n):
        self.client.request("GET", f"/request/{n + 1}/ok")
        response = self.client.getresponse()
        assert response.status == 200
        context, *spans = json.loads(response.read())
        assert context > getattr(self, "last_context", 0)
        self.last_context = context
        return spans

    @staticmethod
    def valid_response(n, actual):
        return len(actual) == len(set(actual)) == 4 and all(isinstance(i, int) and i > 0 for i in actual)

    def valid_sample(self, value, count):
        return self.last_context - count < (value >> 32) & 0xffffff <= self.last_context and (value >> 22) & 1023 == 200


if __name__ == "__main__":
    if sys.argv[1:] == ["benchmark"]:
        benchmark.main(WebLive(sample=benchmark.SAMPLE_PERCENT, fixture="./ald-trace", fields=[FIELD]), FIELD)
    else:
        os.environ["ALD_BATCH_SIZE"] = "100"
        fields = [dict(FIELD, function=f"ald_{probe}_v1") for probe in PROBES]
        class Builtins(WebLive):
            canaries = (*Live.canaries, *CANARIES)

            def start_agent(self):
                policy = json.loads(self.policy.read_text())
                policy["applications"][0]["adapter_version"] = 1
                self.policy.write_text(json.dumps(policy))
                super().start_agent()

        with tempfile.TemporaryFile() as output:
            live = Builtins(fixture="./ald-trace", fields=fields)
            live.agent_output = output
            with live:
                run(live)
