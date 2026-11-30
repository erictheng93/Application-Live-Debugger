"""Verify raw evidence, retain compressed serial logs and write a compact JSON report."""
import argparse
import base64
import gzip
import hashlib
import json
import math
from pathlib import Path
import struct
import zlib


def records(data, kind):
    prefix = kind + " "
    return [json.loads(line[len(prefix):]) for line in data.decode().splitlines() if line.startswith(prefix)]


def checked_workloads(data):
    raw = {(r["pair"], r["attached"]):r for r in records(data, "LATENCY_RAW")}
    stats = records(data, "WORKLOAD")
    if len(raw) != len(stats):
        raise ValueError("raw latency records and workload count disagree")
    for stat in stats:
        r = raw.pop((stat["pair"], stat["attached"]))
        if r["format"] != "uint64le-ns+zlib+base64":
            raise ValueError("unknown sample encoding")
        buf = zlib.decompress(base64.b64decode(r["samples"], validate=True))
        samples = sorted(n for n, in struct.iter_unpack("<Q", buf))
        if len(samples) != r["count"] or len(samples) != sum(s["hits"] for s in stat["segments"]):
            raise ValueError("raw sample count mismatch")
        for percentile in (95, 99):
            if samples[math.ceil(len(samples) * percentile / 100) - 1] != stat[f"p{percentile}_ns"]:
                raise ValueError("raw sample percentile mismatch")
    return stats


def run_env(name, data):
    """The runner's single ALD_ENV line; every log must carry one so evidence can be tied to exact bytes."""
    found = records(data, "ALD_ENV")
    if len(found) != 1:
        raise ValueError(f"{name} log lacks exactly one ALD_ENV record (NFR-06)")
    return found[0]


def compact(row):
    spans = row["segments"]
    summary = {k:row[k] for k in ("pair", "attached", "rate", "achieved_hz", "cpu_percent", "p95_ns", "p99_ns")}
    summary.update(hits=sum(s["hits"] for s in spans), load_seconds=sum(s["elapsed"] for s in spans),
                   gap_seconds=sum(s.get("gap_ns",0) for s in spans) / 1e9,
                   peak_rss_bytes=[max(s["peak_rss_bytes"][i] for s in spans) for i in (0,1)])
    if row["attached"]:
        summary.update(captured=sum(s["session"]["captured"] for s in spans),
                       dropped=sum(s["session"]["dropped"] for s in spans),
                       verified_full_window_seconds=sum(s["elapsed"] for s in spans if s["attached_after_load"]),
                       stop_reasons=[s["session"]["reason"] for s in spans],
                       all_windows_stayed_attached=all(s["attached_after_load"] for s in spans))
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("matrix", type=Path)
    parser.add_argument("benchmark", type=Path)
    parser.add_argument("floor", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    results = {k:getattr(args,k).read_bytes() for k in ("matrix", "benchmark", "floor")}
    matrix, benchmark, floor = (results[k] for k in ("matrix", "benchmark", "floor"))
    if any([line for line in data.splitlines() if line.startswith(b"ALD_GUEST_EXIT=")]
           != [b"ALD_GUEST_EXIT=0"] for data in (matrix, floor)):
        raise ValueError("a correctness or count-only guest failed")
    envs = {k: run_env(k, data) for k, data in results.items()}
    for name in ("ald-agent", "ald-ebpf"):
        digests = {k: e["sha256"].get(name) for k, e in envs.items()}
        if len(set(digests.values())) != 1 or None in digests.values():
            raise ValueError(f"{name} digests differ between logs: {digests}")
    if len({e["host"].get("git_commit") for e in envs.values()}) != 1 or any(
            e["host"].get("accelerator") != envs["benchmark"]["host"].get("accelerator") for e in envs.values()):
        raise ValueError("logs come from different commits or accelerators")
    gate, = records(benchmark, "PERFORMANCE_GATE")
    captures = records(matrix, "CAPTURE_TRUTH")
    truth = records(matrix, "TRUTH_VALUES")
    if not captures or len(truth) != len(captures):
        raise ValueError("missing fixture truth table")
    for obs, summary in zip(truth, captures):
        expected = {"sequence":list(range(100)), "quantity":[i-50 for i in range(100)],
                    "subtotal":[(i-50)*17 for i in range(100)], "$return":[i*17-847 for i in range(100)]}
        if (obs["inputs"] != list(range(100)) or obs["observed"] != expected[obs["field"]["variable"]]
                or obs["expected"] != obs["observed"] or len(obs["inputs"]) != summary["cases"]
                or obs["field"] != summary["field"] or obs["optimization"] != summary["optimization"]
                or summary["dropped"] or not summary["probe_detached"]):
            raise ValueError("fixture truth evidence mismatch")
    workloads = checked_workloads(benchmark)
    checked_workloads(floor)
    pairs = records(benchmark, "PAIR")
    if len(pairs) != 5 or len(records(floor, "TRAP_PAIR")) != 5:
        raise ValueError("missing paired observations")
    env, = records(benchmark,"ENV")
    matrix_env = records(matrix, "MATRIX_ARTIFACTS")
    if len(matrix_env) != 1:
        raise ValueError("missing matrix artifact digests")
    same_capture = {key: matrix_env[0][key] == env["sha256"][key] for key in ("ald-agent","ald-ebpf")}
    if not all(same_capture.values()):
        raise ValueError("matrix and benchmark release artifacts differ")
    floor_env = records(floor, "FLOOR_ENV")
    same_floor = floor_env[0]["fixture_sha256"] == env["sha256"]["ald-fixture"] if floor_env else None
    if not same_floor:
        raise ValueError("count-only run lacks matching release fixture digest")
    stress, = records(benchmark,"STRESS")
    summary, = records(benchmark,"PAIRED_SUMMARY")
    # NFR-03 as amended (PRD 9.2): one uninterrupted 30 s-TTL session at 0.25% per probed side.
    if (summary["sample_percent"], summary["session_ttl_seconds"], summary["max_events"], summary["offered_hz"],
            summary["window_seconds"], summary["pairs"]) != (0.25, 30, 100, 1000, 29, 5):
        raise ValueError("benchmark parameters differ from NFR-03")
    limits = {"cpu_percent": 5, "p95_ns": 5, "p99_ns": 10}
    thresholds = {key: True for key in limits}
    full_windows = True
    for pair_id in range(5):
        baseline, = (w for w in workloads if w["pair"] == pair_id and not w["attached"])
        probed, = (w for w in workloads if w["pair"] == pair_id and w["attached"])
        for key, limit in limits.items():
            thresholds[key] &= baseline[key] > 0 and (probed[key] / baseline[key] - 1) * 100 <= limit
        for workload in (baseline, probed):
            span, = workload["segments"]
            full_windows &= (workload["rate"] == 1000 and span["requested_hits"] == 29_000
                             and span["hits"] == span["requested_hits"] and span["hits"] / span["elapsed"] >= 0.99 * 1000)
        span, = probed["segments"]
        session = span["session"]
        full_windows &= (span["attached_after_load"] and session["reason"] == "cancelled"
                         and 0 < session["captured"] < 100 and session["dropped"] == 0)
    if thresholds != gate["thresholds"] or full_windows != gate["traffic_and_attachment"]:
        raise ValueError("reported performance gate disagrees with paired measurements")
    passed = full_windows and all(thresholds.values())
    exits = [line for line in benchmark.decode().splitlines() if line.startswith("ALD_GUEST_EXIT=")]
    if exits != [f"ALD_GUEST_EXIT={int(not passed)}"]:
        raise ValueError("benchmark process status disagrees with the measured gate")
    trap, = records(floor,"TRAP_SUMMARY")
    accelerator = envs["benchmark"]["host"].get("accelerator")
    # A TCG (software emulation) measurement is never a native result.
    report = {"run_env":envs, "accelerator":accelerator, "native_result":accelerator == "kvm",
              "environment":env, "matrix_matches_benchmark":same_capture,
              "floor_fixture_matches_benchmark":same_floor, "benchmark_passed":passed,"gate":gate, "paired_summary":summary,
              "per_pair":pairs, "workloads":[compact(r) for r in workloads],
              "stress":stress, "count_only_perf_uprobe":{"environment":floor_env[0], "summary":trap, "pairs":records(floor,"TRAP_PAIR")},
              "matrix":{"artifact_sha256":matrix_env[0], "fixtures":records(matrix,"MATRIX"), "live_checks":captures,
                        "matched_values":sum(r["cases"] for r in captures)},
              "log_sha256":{k:hashlib.sha256(data).hexdigest() for k,data in results.items()}}
    args.output.mkdir(parents=True, exist_ok=True)
    for key, data in results.items():
        (args.output / f"{key}.serial.log.gz").write_bytes(gzip.compress(data, mtime=0))
    (args.output / "results.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
