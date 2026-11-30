"""Measure the live diagnostic pipeline and the same fixture without an attached probe."""
import array
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import math
import os
from pathlib import Path
import statistics
import subprocess
import time
import zlib

from live import ENTRY, Live


def emit(label, data):
    print(label, json.dumps(data, separators=(",", ":"), sort_keys=True), flush=True)


def process_usage(pid):
    stat = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return int(stat[11]) + int(stat[12]), int(stat[21]) * os.sysconf("SC_PAGE_SIZE")


def process_groups(live):
    # The watchdog belongs to the measured agent. Resolver workers finish before attach.
    children = {int(pid) for path in Path(f"/proc/{live.agent.pid}/task").glob("*/children")
                for pid in path.read_text().split()}
    return ([live.fixture.pid], [live.agent.pid, *sorted(children)])


def group_usage(pids):
    usage = [process_usage(pid) for pid in pids]
    return sum(ticks for ticks, _ in usage), sum(rss for _, rss in usage)


def traffic(live, rate, seconds, stop=None, batch_size=1, samples=None):
    """Pace individual requests and check every normal application response."""
    count = int(rate * seconds)
    period = 1_000_000_000 // rate
    groups = process_groups(live)
    usage = [group_usage(pids) for pids in groups]
    rss = [r for _, r in usage]
    if samples is None:
        samples = array.array("Q")
    origin = time.monotonic_ns()
    duration = int(seconds * 1_000_000_000)
    for index in range(0, count, batch_size):
        due = origin + index * period
        wait = due - time.monotonic_ns()
        if wait > 0:
            time.sleep(wait / 1e9)
        start = time.monotonic_ns()
        # Without a stop event every requested call is sent even if the window overruns; the overrun
        # shows up in elapsed time and the achieved rate instead of silently shrinking the request count.
        if stop is not None and (start >= origin + duration or stop.is_set()):
            break
        stop_index = min(index + batch_size, count)
        if batch_size > 1:
            live.fixture.stdin.write("".join(f"{n}\n" for n in range(index, stop_index)).encode())
            live.fixture.stdin.flush()
        for n in range(index, stop_index):
            actual = live.hit(n) if batch_size == 1 else live.fixture.stdout.readline().decode().strip()
            end = time.monotonic_ns()
            if actual != f"{n},{n - 50},{17 * n - 847}":
                raise RuntimeError("unexpected application response")
            samples.append(end - start)
        if index and index % rate == 0:
            rss = [max(peak, group_usage(pids)[1]) for peak, pids in zip(rss, groups)]
    remaining = (origin + duration - time.monotonic_ns()) / 1e9
    if remaining > 0 and stop is None:
        time.sleep(remaining)
    elapsed = (time.monotonic_ns() - origin) / 1e9
    final_usage = [group_usage(pids) for pids in groups]
    rss = [max(peak, final[1]) for peak, final in zip(rss, final_usage)]
    ticks = [final[0] - before[0] for final, before in zip(final_usage, usage)]
    return samples, {"start_ns": origin, "elapsed": elapsed, "hits": len(samples), "requested_seconds": seconds,
                     "requested_hits": count, "cpu_ticks": ticks, "peak_rss_bytes": rss}


def workload(live, rate, windows, attached, pair, batch_size=1):
    last_end = None
    series = []
    all_samples = array.array("Q")
    for seconds in windows:
        session = live.inspect(ENTRY) if attached else None
        samples, segment = traffic(live, rate, seconds, batch_size=batch_size)
        if last_end is not None:
            segment["gap_ns"] = segment["start_ns"] - last_end
        last_end = segment["start_ns"] + round(segment["elapsed"] * 1e9)
        if attached:
            # A completed budget/TTL ends coverage before an interval's close.
            current = live.cli("status", session)
            segment["attached_after_load"] = not current["probe_detached"]
            if not current["probe_detached"]:
                current = live.cli("cancel", session)
            if not current["probe_detached"] or current["status"] == "failed":
                raise RuntimeError(f"failed cleanup: {current}")
            segment["session"] = {k: current[k] for k in ("session_id", "status", "reason", "captured", "dropped")}
            if any(e["result"]["status"] != "captured" or not 0 <= e["result"]["value"] < segment["hits"]
                   for e in current["events"]):
                raise RuntimeError("invalid captured benchmark sequence")
        series.append(segment)
        all_samples.extend(samples)
    if not all_samples:
        raise RuntimeError("no load samples")
    sorted_samples = sorted(all_samples)
    elapsed = sum(s["elapsed"] for s in series)
    cpu = sum(sum(s["cpu_ticks"]) for s in series) / os.sysconf("SC_CLK_TCK") / elapsed * 100
    stats = {
        "rate": rate, "achieved_hz": len(sorted_samples) / elapsed, "cpu_percent": cpu,
        "p95_ns": sorted_samples[math.ceil(len(sorted_samples) * 0.95) - 1],
        "p99_ns": sorted_samples[math.ceil(len(sorted_samples) * 0.99) - 1],
        "segments": series, "attached": attached, "pair": pair,
    }
    emit("WORKLOAD", stats)
    emit("LATENCY_RAW", {"pair": pair, "attached": attached, "rate": rate, "count":len(all_samples),
                         "format":"uint64le-ns+zlib+base64",
                         "samples":base64.b64encode(zlib.compress(all_samples.tobytes())).decode()})
    return stats


def single_session(live):
    """Observe a single 30-second request, including the real quota-stop interval."""
    session = live.inspect(ENTRY, count=100, ttl=30)
    start = time.monotonic_ns()

    def observe():
        last_active_lower = start
        while time.monotonic_ns() - start < 35_000_000_000:
            before = time.monotonic_ns()
            status = live.cli("status", session)
            after = time.monotonic_ns()
            if status["probe_detached"]:
                return status, last_active_lower, after
            last_active_lower = before
            time.sleep(0.1)
        raise RuntimeError("single-session detach was not observed")

    with ThreadPoolExecutor(max_workers=1) as executor:
        watcher = executor.submit(observe)
        _, load = traffic(live, 1000, 30)
        final, lower, upper = watcher.result()
    events = final["events"]
    expired = final["reason"] == "ttl"
    exhausted = final["reason"] == "event_budget" and final["captured"] == 100
    if not (expired or exhausted) or final["dropped"] or not events:
        raise RuntimeError(f"unexpected single-session quota result: {final['reason']}")
    last = events[-1]
    if last["result"]["status"] != "captured":
        raise RuntimeError("failed quota-boundary capture")
    quota_hit = last["result"]["value"] + 1 if exhausted else None
    emit("SINGLE_SESSION", {"requested_seconds":30,"offered_hz":1000,"sample_percent":1,"max_events":100,
         "load_hits":load["hits"],"load_elapsed_seconds":load["elapsed"],"session_id":session,
         "reason":final["reason"],"captured":final["captured"],"dropped":final["dropped"],
         "probe_detached":final["probe_detached"],"hits_at_budget":quota_hit,
         "hits_after_budget":load["hits"]-quota_hit if exhausted else None,
         "budget_capture_seconds_after_attach_ack":(last["timestamp_ns"]-start)/1e9 if exhausted else None,
         "detach_seconds_after_attach_ack_lower":(max(lower,last["timestamp_ns"])-start)/1e9,
         "detach_seconds_after_attach_ack_upper":(upper-start)/1e9})
    return expired and load["elapsed"] >= 30


WARMUP_SECONDS = int(os.environ.get("ALD_WARMUP_SECONDS", "10"))
EXTENDED_HZ = 250  # fixture-only: 1% of 250/s is ~2.5 events/s, so ~75 events fit one 30 s session's 100-event cap.


def window_complete(rate, segment):
    """Requested count sent and the offered rate sustained within 1% (a real shortfall, not a loop artefact)."""
    return segment["hits"] == segment["requested_hits"] and segment["hits"] / segment["elapsed"] >= 0.99 * rate


def extended_single_session(live):
    """Additional, non-gating measurement: one uninterrupted 30 s session per side with a lowered offered rate."""
    increases = {key: [] for key in ("cpu_percent", "p95_ns", "p99_ns")}
    for pair in range(5):
        observations = {}
        for attached in (bool(pair % 2), not bool(pair % 2)):
            observations[attached] = workload(live, EXTENDED_HZ, [30], attached, f"extended_{pair}")
        base, probe = observations[False], observations[True]
        segment, = probe["segments"]
        deltas = {key: (probe[key] / base[key] - 1) * 100 for key in increases}
        for key, value in deltas.items():
            increases[key].append(value)
        emit("EXTENDED_PAIR", {"pair": pair, "increase_percent": deltas, "reason": segment["session"]["reason"],
                               "captured": segment["session"]["captured"], "dropped": segment["session"]["dropped"],
                               "attached_for_whole_load": segment["attached_after_load"],
                               "baseline_complete": window_complete(EXTENDED_HZ, base["segments"][0]),
                               "probed_complete": window_complete(EXTENDED_HZ, segment)})
    emit("EXTENDED_SUMMARY", {"offered_hz": EXTENDED_HZ, "sample_percent": 1, "max_events": 100, "window_seconds": 30,
                              "deviates_from_prd": "offered rate is 250/s instead of 1000/s so that one 1% session needs ~30 s to reach the 100-event cap (PRD NFR-03 vs 7.1)",
                              "gating": False,
                              "increase_percent": {k: {"median": statistics.median(v), "worst": max(v)} for k, v in increases.items()}})


def main():
    jit = Path("/proc/sys/net/core/bpf_jit_enable")
    emit("ENV", {"bpf_jit_enable":jit.read_text().strip() if jit.exists() else None,"kernel":os.uname().release,"arch":os.uname().machine,
         "cpu":next(s for s in Path("/proc/cpuinfo").read_text().splitlines() if s.startswith("model name")),
         "toolchain":Path("toolchain.txt").read_text(),
         "bpf":subprocess.check_output(["bpftool","version"],text=True).strip(),
         "sha256":{p:hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in ("ald-fixture","ald-agent","ald-ebpf")},
         "clock_ticks_per_second":os.sysconf("SC_CLK_TCK"),"cpu_groups":["fixture","agent and watchdog"],
         "sample_percent":1,"warmup_seconds":WARMUP_SECONDS,"optimization":"release opt-level=3 debuginfo=2 strip=none"})
    increments = {key: [] for key in ("cpu_percent", "p95_ns", "p99_ns")}
    sufficient = True
    with Live(sample=1) as live:
        traffic(live, 1000, WARMUP_SECONDS)
        warmup = live.inspect(ENTRY)
        traffic(live, 1000, WARMUP_SECONDS)
        finished = live.cli("cancel", warmup)
        if not finished["probe_detached"] or not finished["captured"]:
            raise RuntimeError("probed warm-up failed")
        for pair in range(5):
            observations = {}
            for attached in (bool(pair % 2), not bool(pair % 2)):
                observations[attached] = workload(live, 1000, [5]*6, attached, pair)
            base, probe = observations[False], observations[True]
            deltas = {}
            for key in increments:
                deltas[key] = (probe[key] / base[key] - 1)*100 if base[key] else None
                if deltas[key] is not None:
                    increments[key].append(deltas[key])
            for stats in (base,probe):
                sufficient &= all(window_complete(1000, s) for s in stats["segments"])
            sufficient &= all(s["attached_after_load"] and s["session"]["captured"] > 0 for s in probe["segments"])
            emit("PAIR", {"pair":pair,"increase_percent":deltas,
                          "absolute_cpu_increase_points":probe["cpu_percent"]-base["cpu_percent"]})
        summary = {k:{"median":statistics.median(v),"worst":max(v)} for k,v in increments.items() if v}
        emit("PAIRED_SUMMARY", {"requested_traffic_and_attachment":sufficient,"increase_percent":summary,
                                "warmup_seconds":WARMUP_SECONDS,
                                "sample_windows":"six consecutive budgeted 5s windows per side; gaps logged"})
        covered_single_session = single_session(live)
        extended_single_session(live)

        def bpf_objects():
            return {kind:{entry["id"] for entry in json.loads(subprocess.check_output(["bpftool","-j",kind,"show"]))}
                    for kind in ("map","prog","link")}
        objects = bpf_objects()
        stress_base = workload(live, 10000, [3], False, "stress_baseline")
        stress = workload(live, 10000, [3], True, "stress")
        recovery = workload(live, 10000, [3], False, "recovery")
        clean = bpf_objects() == objects
        emit("STRESS", {"baseline_hz":stress_base["achieved_hz"],"achieved_hz":stress["achieved_hz"],
                        "post_detach_hz":recovery["achieved_hz"],"reclaimed_objects":clean})
        if not clean:
            raise RuntimeError("stress run retained kernel resources")
        limits = {"cpu_percent":5, "p95_ns":5, "p99_ns":10}
        thresholds = {key: len(increments[key]) == 5 and max(increments[key]) <= limit for key,limit in limits.items()}
        emit("PERFORMANCE_GATE", {"thresholds":thresholds,"traffic_and_attachment":sufficient,
             "single_uninterrupted_30s_session":"covered" if covered_single_session else "coverage_unverified","guest_hardware":os.uname().machine})
        if not covered_single_session or not sufficient or not all(thresholds.values()):
            raise SystemExit(1)


if __name__ == "__main__":
    main()
