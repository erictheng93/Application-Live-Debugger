"""Verify raw evidence, retain compressed serial logs and write a compact JSON report."""
import argparse
import base64
import gzip
import hashlib
import json
import math
import re
import statistics
from pathlib import Path
import struct
import zlib


def records(data, kind):
    prefix = kind + " "
    return [json.loads(line[len(prefix):]) for line in data.decode().splitlines() if line.startswith(prefix)]


def checked_workloads(data, clock_ticks):
    latency_rows = records(data, "LATENCY_RAW")
    raw = {(r["pair"], r["attached"]): r for r in latency_rows}
    if clock_ticks <= 0 or len(raw) != len(latency_rows):
        raise ValueError("invalid clock tick rate or duplicate raw latency record")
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
        spans = stat["segments"]
        if not samples or any(s["elapsed"] <= 0 or len(s["cpu_ticks"]) != 2 or min(s["cpu_ticks"]) < 0 for s in spans):
            raise ValueError("invalid workload observations")
        elapsed = sum(s["elapsed"] for s in spans)
        cpu_percent = sum(sum(s["cpu_ticks"]) for s in spans) * 100 / clock_ticks / elapsed
        if (r["rate"] != stat["rate"] or not math.isclose(cpu_percent, stat["cpu_percent"])
                or not math.isclose(len(samples) / elapsed, stat["achieved_hz"])):
            raise ValueError("reported workload differs from measured ticks or hit rate")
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
        if "condition_unmatched" in spans[0]["session"]:
            summary["condition_unmatched"] = sum(s["session"]["condition_unmatched"] for s in spans)
        summary.update(captured=sum(s["session"]["captured"] for s in spans),
                       dropped=sum(s["session"]["dropped"] for s in spans),
                       verified_full_window_seconds=sum(s["elapsed"] for s in spans if s["attached_after_load"]),
                       stop_reasons=[s["session"]["reason"] for s in spans],
                       all_windows_stayed_attached=all(s["attached_after_load"] for s in spans))
    return summary


def release_environment(env):
    host = env["host"]
    return (env["arch"] == "x86_64" and env["kernel"].startswith("6.6.")
            and host.get("host_arch") == "x86_64" and host.get("host_os") == "Linux"
            and host.get("runner_class") == "dedicated" and host.get("accelerator") == "direct"
            and host.get("host_kernel") == env["kernel"]
            and host.get("host_virt") in {"none", "kvm", "amazon", "microsoft", "google", "vmware", "xen", "bhyve", "qemu", "oracle", "parallels"}
            and host.get("systemd_detect_virt") == host["host_virt"]
            and host.get("git_dirty") == "no"
            and re.fullmatch(r"[0-9a-f]{40}", host.get("git_commit", "")) is not None)


METRICS = ("cpu_percent", "p95_ns", "p99_ns")


def cost_per_hit(workload, ticks):
    spans = workload["segments"]
    return 1e6 * sum(sum(s["cpu_ticks"]) for s in spans) / ticks / sum(s["hits"] for s in spans)


def increases(baseline, measured):
    return {k: 100 * (measured[k] / baseline[k] - 1) if baseline[k] else None for k in METRICS}


def distribution(values):
    return {"median": statistics.median(values), "worst": max(values)}


def full_window(row):
    span, = row["segments"]
    return (row["rate"] == 1000 and span["requested_seconds"] == 29
            and span["hits"] == span["requested_hits"] == 29000 and span["elapsed"] >= 29
            and row["achieved_hz"] >= 990)


def check_floor(data, env, fixture_only):
    if (env["reference_iterations"], env["pairs"], env["window_seconds"]) != (0, 5, 29):
        raise ValueError("count-only floor parameters differ from control")
    ticks = env["clock_ticks_per_second"]
    rows = checked_workloads(data, ticks)
    pairs = records(data, "TRAP_PAIR")
    if len(pairs) != 5 or len(rows) != 11 or sum(w["pair"] == "unattached_warmup" for w in rows) != 1:
        raise ValueError("missing count-only intervals")
    results = {key: [] for key in (*METRICS, "extra_cpu_us_per_hit")}
    for i in range(5):
        pair, = (p for p in pairs if p["pair"] == i)
        baseline, = (r for r in rows if r["pair"] == f"no_uprobe_{i}")
        counted, = (r for r in rows if r["pair"] == f"kernel_uprobe_{i}")
        if any(w["attached"] or not full_window(w) or (fixture_only and w["segments"][0]["cpu_ticks"][1])
               for w in (baseline, counted)):
            raise ValueError("incomplete or instrumented count-only control")
        if counted["segments"][0]["hits"] != pair["verified_kernel_hits"]:
            raise ValueError("perf counter differs from verified requests")
        deltas = increases(baseline, counted)
        base_us = cost_per_hit(baseline, ticks)
        extra_us = cost_per_hit(counted, ticks) - base_us
        if (pair["increase_percent"] != deltas or not math.isclose(pair["baseline_cpu_us_per_hit"], base_us)
                or not math.isclose(pair["extra_cpu_us_per_hit"], extra_us, abs_tol=1e-9)):
            raise ValueError("count-only reported cost differs from paired observations")
        for key, value in {**deltas, "extra_cpu_us_per_hit": extra_us}.items():
            results[key].append(value)
    summary, = records(data, "TRAP_SUMMARY")
    if summary != {k: distribution(v) for k, v in results.items()}:
        raise ValueError("count-only summary differs from paired observations")
    return summary, pairs


def common_digest(entries):
    values = {mapping.get(name) for mapping, name in entries}
    if len(values) != 1 or re.fullmatch(r"[0-9a-f]{64}", values.pop() or "") is None:
        raise ValueError(f"missing or differing SHA-256 for {[name for _, name in entries]}")


def floor_result(data):
    env, = records(data, "FLOOR_ENV")
    runtime = run_env("floor", data)
    if [line for line in data.splitlines() if line.startswith(b"ALD_GUEST_EXIT=")] != [b"ALD_GUEST_EXIT=0"]:
        raise ValueError("count-only experiment did not finish successfully")
    common_digest([(runtime["sha256"], "ald-fixture"), (env, "fixture_sha256")])
    common_digest([(runtime["sha256"], "fixtures/synchronous.rs")])
    if (runtime["kernel"], runtime["arch"]) != (env["kernel"], env["arch"]):
        raise ValueError("count-only runtime and workload environments differ")
    present = {name for name in ("ald-agent", "ald-ebpf") if name in runtime["sha256"]}
    if len(present) == 1:
        raise ValueError("incomplete agent payload")
    fixture_only = not present
    if fixture_only and runtime["host"].get("accelerator") != "direct":
        raise ValueError("missing capture artifacts in guest floor run")
    summary, pairs = check_floor(data, env, fixture_only)
    return {"environment": env, "summary": summary, "pairs": pairs, "fixture_only": fixture_only}


def read_log(path):
    data = path.read_bytes()
    return gzip.decompress(data) if data.startswith(b"\x1f\x8b") else data


def check_pairs(workloads, env, pairs, summary, gate, never=False):
    # NFR-03 as amended (PRD 9.2): one uninterrupted 30 s-TTL session at 0.25% per probed side.
    if (env["sample_percent"] != summary["sample_percent"] or env["warmup_seconds"] != summary["warmup_seconds"]
            or gate["guest_hardware"] != env["arch"]):
        raise ValueError("benchmark workload and reported run parameters differ")
    if (summary["sample_percent"], summary["session_ttl_seconds"], summary["max_events"], summary["offered_hz"],
            summary["window_seconds"], summary["pairs"]) != (0.25, 30, 100, 1000, 29, 5):
        raise ValueError("benchmark parameters differ from NFR-03")
    limits = {"cpu_percent": 5, "p95_ns": 5, "p99_ns": 10}
    thresholds = {key: True for key in limits}
    full_windows = True
    extra_costs = []
    relative_costs = {key: [] for key in limits}
    if env["reference_iterations"] != 50_000 or env["proposed_cpu_limit_us"] != 5.0:
        raise ValueError("unexpected NFR-03 reference workload or proposed cost limit")
    if len(pairs) != 5:
        raise ValueError("missing benchmark pairs")
    for index in range(5):
        pair_id = f"never-{index}" if never else index
        baseline, = (w for w in workloads if w["pair"] == pair_id and not w["attached"])
        probed, = (w for w in workloads if w["pair"] == pair_id and w["attached"])
        pair, = (p for p in pairs if p["pair"] == pair_id)
        costs = [cost_per_hit(w, env["clock_ticks_per_second"]) for w in (baseline, probed)]
        extra_costs.append(costs[1] - costs[0])
        if (not math.isclose(pair["baseline_cpu_us_per_hit"], costs[0])
                or not math.isclose(pair["extra_cpu_us_per_hit"], extra_costs[-1], abs_tol=1e-9)):
            raise ValueError("reported CPU cost disagrees with raw ticks")
        deltas = increases(baseline, probed)
        if pair["increase_percent"] != deltas:
            raise ValueError("reported relative change differs from paired observations")
        for key, limit in limits.items():
            value = deltas[key]
            thresholds[key] &= value is not None and value <= limit
            if value is not None:
                relative_costs[key].append(value)
        span, = probed["segments"]
        session = span["session"]
        if never and session["condition_unmatched"] != span["hits"]:
            raise ValueError("condition count differs from fixture hits")
        sufficient = (full_window(baseline) and full_window(probed) and span["attached_after_load"]
                      and session["reason"] == "cancelled" and (session["captured"] == 0 if never else 0 < session["captured"] < 100) and session["dropped"] == 0)
        if (pair["sufficient"] != sufficient or pair["captured"] != session["captured"]
                or pair["dropped"] != session["dropped"] or pair["stop_reason"] != session["reason"]
                or pair["attached_for_whole_window"] != span["attached_after_load"]
                or pair["achieved_hz"] != {"baseline": baseline["achieved_hz"], "probed": probed["achieved_hz"]}
                or pair["absolute_cpu_increase_points"] != probed["cpu_percent"] - baseline["cpu_percent"]):
            raise ValueError("reported pair disagrees with observed window")
        full_windows &= sufficient
    if (summary["requested_traffic_and_attachment"] != full_windows
            or summary["increase_percent"] != {k: distribution(v) for k, v in relative_costs.items() if v}):
        raise ValueError("paired summary differs from measurements")
    if thresholds != gate["thresholds"] or full_windows != gate["traffic_and_attachment"]:
        raise ValueError("reported performance gate disagrees with paired measurements")
    absolute_ok = max(extra_costs) < env["proposed_cpu_limit_us"]
    if (gate["absolute_cpu_cost_ok"] != absolute_ok or summary["extra_cpu_us_per_hit"] !=
            {"median": statistics.median(extra_costs), "worst": max(extra_costs)}):
        raise ValueError("absolute CPU cost summary mismatch")
    passed = full_windows and all(thresholds.values()) and absolute_ok
    return full_windows, passed


def check_release_pairs(benchmark, workloads, env, pairs, summary, gate):
    full_windows, passed = check_pairs(workloads, env, pairs, summary, gate)
    if env["performance_mode"] not in ("hosted", "release"):
        raise ValueError("unknown performance mode")
    hosted = env["performance_mode"] == "hosted"
    exits = [line for line in benchmark.decode().splitlines() if line.startswith("ALD_GUEST_EXIT=")]
    if exits != [f"ALD_GUEST_EXIT={int(not full_windows or (not hosted and not passed))}"]:
        raise ValueError("benchmark process status disagrees with the measured gate")
    return full_windows, passed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("matrix", type=Path, nargs="?")
    parser.add_argument("benchmark", type=Path, nargs="?")
    parser.add_argument("floor", type=Path, nargs="?")
    parser.add_argument("output", type=Path, nargs="?")
    parser.add_argument("--release", action="store_true", help="require eligible, passing release evidence")
    parser.add_argument("--floor-only", type=Path, metavar="LOG", help="verify a count-only experiment independently")
    args = parser.parse_args()
    if args.floor_only:
        if args.release or any((args.matrix, args.benchmark, args.floor, args.output)):
            parser.error("--floor-only takes a single log")
        print(json.dumps(floor_result(read_log(args.floor_only)), indent=2, sort_keys=True))
        return
    if not all((args.matrix, args.benchmark, args.floor, args.output)):
        parser.error("provide matrix, benchmark, floor and output")
    results = {k: read_log(getattr(args, k)) for k in ("matrix", "benchmark", "floor")}
    matrix, benchmark, floor = (results[k] for k in ("matrix", "benchmark", "floor"))
    if any([line for line in data.splitlines() if line.startswith(b"ALD_GUEST_EXIT=")]
           != [b"ALD_GUEST_EXIT=0"] for data in (matrix, floor)):
        raise ValueError("a correctness or count-only guest failed")
    envs = {k: run_env(k, data) for k, data in results.items()}
    payloads = {k: e["sha256"] for k, e in envs.items()}
    for name in ("ald-agent", "ald-ebpf"):
        common_digest([(payloads[k], name) for k in ("matrix", "benchmark")])
    for name in ("ald-artifact", "live.py", "toolchain.txt"):
        common_digest([(sha, name) for sha in payloads.values()])
    common_digest([(payloads["matrix"], "synchronous.rs"), (payloads["benchmark"], "fixtures/synchronous.rs"),
                   (payloads["floor"], "fixtures/synchronous.rs")])
    common_digest([(payloads["matrix"], "fixture-3"), (payloads["benchmark"], "ald-fixture"),
                   (payloads["floor"], "ald-fixture")])
    commits = {e["host"].get("git_commit", "") for e in envs.values()}
    if len(commits) != 1 or not re.fullmatch(r"[0-9a-f]{40}", commits.pop()):
        raise ValueError("logs lack a shared source commit")
    common_digest([(e["host"], "runner_script_sha256") for e in envs.values()])
    gate, = records(benchmark, "PERFORMANCE_GATE")
    captures = records(matrix, "CAPTURE_TRUTH")
    truth = records(matrix, "TRUTH_VALUES")
    if not captures or len(truth) != len(captures):
        raise ValueError("missing fixture truth table")
    aslr, = records(matrix, "ASLR_CHECK")
    if (not aslr["randomize_va_space"] or len(set(aslr["load_bias"])) < 2 or aslr["elf_type"] != "ET_DYN"
            or any(sum(line.startswith(prefix) for line in matrix.splitlines()) != 1
                   for prefix in (b"RET_SITES ", b"MERGE_GUARD ", b"SHADOW_GUARD "))):
        raise ValueError("missing or incomplete matrix probe regressions")
    fixtures = records(matrix, "MATRIX")
    if len(fixtures) != 4 or {f["optimization"] for f in fixtures} != set(range(4)):
        raise ValueError("missing optimization fixture")
    required = set()
    fields = {"fixture_quantity.sequence", "calculate_total.quantity", "calculate_total.subtotal"}
    for f in fixtures:
        opt = f["optimization"]
        common_digest([(payloads["matrix"], f"fixture-{opt}"), (f, "sha256")])
        if (set(f["resolved_sites"]) != fields or f["fixture_truth_cases"] != 101
                or f["target"] != envs["matrix"]["arch"] or f["kernel"] != envs["matrix"]["kernel"]):
            raise ValueError("matrix fixture identity or expected coverage mismatch")
        for name, site in f["resolved_sites"].items():
            if "pc" in site or opt == 3:
                required.add((opt, name))
        required.add((opt, "calculate_total.$return"))
    observed = {(r["optimization"], r["field"]["function"] + "." + r["field"]["variable"]) for r in captures}
    if len(observed) != len(captures) or observed != required:
        raise ValueError("matrix missing required capture cases")
    for obs, summary in zip(truth, captures):
        expected = {"sequence":list(range(100)), "quantity":[i-50 for i in range(100)],
                    "subtotal":[(i-50)*17 for i in range(100)], "$return":[i*17-847 for i in range(100)]}
        if (obs["inputs"] != list(range(100)) or obs["observed"] != expected[obs["field"]["variable"]]
                or obs["expected"] != obs["observed"] or len(obs["inputs"]) != summary["cases"]
                or obs["field"] != summary["field"] or obs["optimization"] != summary["optimization"]
                or summary["status"] != "completed"
                or summary["build_id"] != next(f["build_id"] for f in fixtures if f["optimization"] == summary["optimization"])
                or summary["dropped"] or not summary["probe_detached"]):
            raise ValueError("fixture truth evidence mismatch")
    env, = records(benchmark,"ENV")
    workloads = checked_workloads(benchmark, env["clock_ticks_per_second"])
    pairs = records(benchmark, "PAIR")
    if len(pairs) != 5 or len(records(floor, "TRAP_PAIR")) != 5:
        raise ValueError("missing paired observations")
    matrix_env = records(matrix, "MATRIX_ARTIFACTS")
    if len(matrix_env) != 1:
        raise ValueError("missing matrix artifact digests")
    same_capture = {}
    for name in ("ald-agent", "ald-ebpf"):
        common_digest([(matrix_env[0], name), (env["sha256"], name), (payloads["matrix"], name)])
        same_capture[name] = True
    floor_report = floor_result(floor)
    floor_env = floor_report["environment"]
    common_digest([(floor_env, "fixture_sha256"), (env["sha256"], "ald-fixture"), (payloads["floor"], "ald-fixture")])
    if any(env[k] != envs["benchmark"][k] for k in ("kernel", "arch")):
        raise ValueError("benchmark workload and runner environments differ")
    if not floor_report["fixture_only"]:
        for name in ("ald-agent", "ald-ebpf"):
            common_digest([(payloads["floor"], name), (payloads["benchmark"], name)])
    stress, = records(benchmark,"STRESS")
    summary, = records(benchmark,"PAIRED_SUMMARY")
    full_windows, passed = check_release_pairs(benchmark, workloads, env, pairs, summary, gate)
    condition_pairs = records(benchmark, "CONDITION_PAIR")
    condition_summary, = records(benchmark, "CONDITION_SUMMARY")
    condition_gate, = records(benchmark, "CONDITION_GATE")
    _, condition_passed = check_pairs(workloads, env, condition_pairs, condition_summary, condition_gate, never=True)
    for name, expected_hz in (("stress_baseline", "baseline_hz"), ("stress", "achieved_hz"), ("recovery", "post_detach_hz")):
        row, = (w for w in workloads if w["pair"] == name)
        if row["attached"] != (name == "stress") or row["rate"] != 10000 or row["achieved_hz"] != stress[expected_hz]:
            raise ValueError("stress record differs from workload")
    if not stress["reclaimed_objects"]:
        raise ValueError("kernel resources were retained")
    hosted = env["performance_mode"] == "hosted"
    accelerator = envs["benchmark"]["host"].get("accelerator")
    same_platform = all(envs["benchmark"].get(k) == envs["floor"].get(k) and envs["benchmark"].get(k)
                        for k in ("kernel", "guest_cpu_model"))
    eligible = (not hosted and not floor_report["fixture_only"] and same_platform
                and envs["matrix"]["arch"] == "x86_64" and envs["matrix"]["kernel"].startswith("6.6.")
                and all(release_environment(envs[k]) for k in ("benchmark", "floor"))
                and all(e["host"].get("git_dirty") == "no" for e in envs.values()))
    if not eligible:
        print("Reference measurement only: release requires clean, dedicated x86-64 Linux 6.6 direct runs.")
    if hosted and not passed:
        print("::warning::Reference performance exceeds the proposed absolute or relative thresholds.")
    report = {"run_env":envs, "accelerator":accelerator, "release_eligible":eligible, "measured_thresholds_passed":passed,
              "environment":env, "matrix_matches_benchmark":same_capture,
              "floor_fixture_matches_benchmark":True, "benchmark_passed":eligible and passed,"gate":gate, "paired_summary":summary,
              "condition_never":{"per_pair":condition_pairs, "paired_summary":condition_summary,
                                 "gate":condition_gate, "measured_thresholds_passed":condition_passed},
              "per_pair":pairs, "workloads":[compact(r) for r in workloads],
              "stress":stress, "count_only_perf_uprobe":floor_report,
              "matrix":{"artifact_sha256":matrix_env[0], "fixtures":records(matrix,"MATRIX"), "live_checks":captures,
                        "matched_values":sum(r["cases"] for r in captures)},
              "log_sha256":{k:hashlib.sha256(data).hexdigest() for k,data in results.items()}}
    args.output.mkdir(parents=True, exist_ok=True)
    for key, data in results.items():
        (args.output / f"{key}.serial.log.gz").write_bytes(gzip.compress(data, mtime=0))
    (args.output / "results.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")

    if not full_windows or (args.release and not (eligible and passed)):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
