"""Regression coverage for distinguishing reference runs and validating the cheap floor."""

import base64
import json
import os
import struct
import unittest
import zlib

from unittest.mock import patch

import benchmark
from report import check_pairs, check_release_pairs, floor_result, release_environment


def direct_env():
    return {
        "arch": "x86_64", "kernel": "6.6.142",
        "host": {
            "host_arch": "x86_64", "host_os": "Linux", "host_kernel": "6.6.142",
            "host_virt": "kvm", "systemd_detect_virt": "kvm", "accelerator": "direct",
            "runner_class": "dedicated", "git_dirty": "no", "git_commit": "a" * 40,
        },
        "sha256": {"ald-fixture": "1" * 64, "fixtures/synchronous.rs": "2" * 64},
    }


def floor_input():
    rows = [("ALD_ENV", direct_env()), ("FLOOR_ENV", {
        "reference_iterations": 0, "pairs": 5, "window_seconds": 29, "clock_ticks_per_second": 100,
        "fixture_sha256": "1" * 64, "arch": "x86_64", "kernel": "6.6.142",
    })]
    names = ["unattached_warmup"] + [f"{label}_{i}" for i in range(5) for label in ("no_uprobe", "kernel_uprobe")]
    for name in names:
        seconds = 1 if name == "unattached_warmup" else 29
        hits = seconds * 1000
        tick_rate = 2 if name.startswith("kernel") else 1
        samples = struct.pack("<Q", 1000) * hits
        rows.extend([
            ("WORKLOAD", {"pair": name, "attached": False, "rate": 1000, "cpu_percent": tick_rate,
                          "achieved_hz": 1000, "p95_ns": 1000, "p99_ns": 1000, "segments": [{
                              "elapsed": seconds, "hits": hits, "requested_hits": hits, "requested_seconds": seconds,
                              "cpu_ticks": [tick_rate * seconds, 0],
                          }]}),
            ("LATENCY_RAW", {"pair": name, "attached": False, "rate": 1000, "count": hits,
                             "format": "uint64le-ns+zlib+base64",
                             "samples": base64.b64encode(zlib.compress(samples)).decode()}),
        ])
    change = {"cpu_percent": 100.0, "p95_ns": 0.0, "p99_ns": 0.0}
    rows.extend(("TRAP_PAIR", {"pair": i, "baseline_cpu_us_per_hit": 10, "extra_cpu_us_per_hit": 10,
                               "verified_kernel_hits": 29000, "increase_percent": change}) for i in range(5))
    rows.append(("TRAP_SUMMARY", {k: {"median": v, "worst": v} for k, v in {**change, "extra_cpu_us_per_hit": 10}.items()}))
    return rows


def serialize(rows):
    return ("\n".join(label + " " + json.dumps(record) for label, record in rows) + "\nALD_GUEST_EXIT=0\n").encode()


class ReportTest(unittest.TestCase):
    def test_condition_over_limit_is_reported_without_failing_release(self):
        workloads, rows = [], []
        hz = os.sysconf("SC_CLK_TCK")
        env = dict(performance_mode="release", sample_percent=0.25, warmup_seconds=benchmark.WARMUP_SECONDS,
                   reference_iterations=50000, proposed_cpu_limit_us=5, clock_ticks_per_second=hz, arch=os.uname().machine)

        def workload(live, rate, windows, attached, pair, field):
            never = "condition" in field
            ticks = 2 * hz if attached and never else hz
            session = dict(reason="cancelled", captured=0 if never else 50, dropped=0,
                           condition_unmatched=29000 if never else 0)
            segment = dict(hits=29000, requested_hits=29000, elapsed=29, requested_seconds=29,
                           cpu_ticks=[ticks, 0], attached_after_load=attached, session=session)
            row = dict(pair=pair, attached=attached, rate=rate, achieved_hz=1000, segments=[segment],
                       cpu_percent=100 * ticks / hz / 29, p95_ns=1000, p99_ns=1000)
            workloads.append(row)
            return row

        def record(label, data):
            rows.append((label, data))

        with patch.object(benchmark, "workload", workload), patch.object(benchmark, "emit", record):
            self.assertTrue(benchmark.run_pairs(None, benchmark.ENTRY, "release", include_condition=True))
        log = serialize(rows)
        pairs = [v for k, v in rows if k == "PAIR"]
        conditions = [v for k, v in rows if k == "CONDITION_PAIR"]
        data = dict(rows)
        self.assertEqual(check_pairs(workloads, env, conditions, data["CONDITION_SUMMARY"],
                                     data["CONDITION_GATE"], never=True), (True, False))
        args = workloads, env, pairs, data["PAIRED_SUMMARY"], data["PERFORMANCE_GATE"]
        self.assertEqual(check_release_pairs(log, *args), (True, True))
        with self.assertRaisesRegex(ValueError, "process status"):
            check_release_pairs(log.replace(b"ALD_GUEST_EXIT=0", b"ALD_GUEST_EXIT=1"), *args)

    def test_condition_success_cannot_override_release_failure(self):
        with patch.object(benchmark, "paired_windows", side_effect=[False, True]):
            self.assertFalse(benchmark.run_pairs(None, benchmark.ENTRY, "release", include_condition=True))

    def test_direct_only_release_environment(self):
        self.assertTrue(release_environment(direct_env()))
        for virt in ("none", "amazon"):
            env = direct_env()
            env["host"].update(host_virt=virt, systemd_detect_virt=virt)
            self.assertTrue(release_environment(env))
        for changes in ({"accelerator": "kvm"}, {"accelerator": "tcg"}, {"host_arch": "aarch64"},
                        {"runner_class": "github-hosted"}, {"git_dirty": "yes"}, {"host_kernel": "6.8.1"},
                        {"host_virt": "docker", "systemd_detect_virt": "docker"}):
            env = direct_env()
            env["host"].update(changes)
            with self.subTest(changes=changes):
                self.assertFalse(release_environment(env))
        env = direct_env()
        env["host"]["host_kernel"] = env["kernel"] = "6.8.1"
        self.assertFalse(release_environment(env))

    def test_reference_floor_requires_ticks_and_every_count(self):
        rows = floor_input()
        self.assertTrue(floor_result(serialize(rows))["fixture_only"])
        pair = next(r for name, r in rows if name == "TRAP_PAIR")
        for key in ("verified_kernel_hits", "extra_cpu_us_per_hit"):
            with self.subTest(key=key):
                pair[key] -= 1
                with self.assertRaises(ValueError):
                    floor_result(serialize(rows))
                pair[key] += 1
        stats = next(r for label, r in rows if label == "WORKLOAD")
        stats["cpu_percent"] = 999
        with self.assertRaisesRegex(ValueError, "measured ticks"):
            floor_result(serialize(rows))


if __name__ == "__main__":
    unittest.main()
