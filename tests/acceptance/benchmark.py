"""Measure the live diagnostic pipeline and the same fixture without an attached probe."""
import array
import base64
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
    record = json.dumps(data, separators=(",", ":"), sort_keys=True)
    if label == "LATENCY_RAW" and (path := os.environ.get("ALD_LATENCY_FILE")):
        with open(path, "a", encoding="ascii") as samples:
            print(label, record, file=samples)
    else:
        print(label, record, flush=True)


def process_usage(pid):
    stat = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return int(stat[11]) + int(stat[12]), int(stat[21]) * os.sysconf("SC_PAGE_SIZE")


def process_groups(live):
    if live.agent is None:
        return ([live.fixture.pid], [])
    # The watchdog belongs to the measured agent. Resolver workers finish before attach.
    children = {int(pid) for path in Path(f"/proc/{live.agent.pid}/task").glob("*/children")
                for pid in path.read_text().split()}
    return ([live.fixture.pid], [live.agent.pid, *sorted(children)])


def group_usage(pids):
    # A short-lived resolver worker may be listed as an agent child and exit mid-window.
    usage = {}
    for pid in pids:
        try:
            usage[pid] = process_usage(pid)
        except (FileNotFoundError, ProcessLookupError):
            pass
    return usage


def group_rss(usage):
    return sum(rss for _, rss in usage.values())


def traffic(live, rate, seconds, stop=None, batch_size=1, samples=None, *, fixed_deadline=False):
    """Pace individual requests and check every normal application response."""
    count = int(rate * seconds)
    period = 1_000_000_000 // rate
    groups = process_groups(live)
    usage = [group_usage(pids) for pids in groups]
    rss = [group_rss(u) for u in usage]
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
        if (fixed_deadline or stop is not None) and start >= origin + duration:
            break
        if stop is not None and stop.is_set():
            break
        stop_index = min(index + batch_size, count)
        if batch_size > 1:
            live.fixture.stdin.write("".join(f"{n}\n" for n in range(index, stop_index)).encode())
            live.fixture.stdin.flush()
        for n in range(index, stop_index):
            actual = live.hit(n) if batch_size == 1 else live.fixture.stdout.readline().decode().strip()
            end = time.monotonic_ns()
            if not live.valid_response(n, actual):
                raise RuntimeError("unexpected application response")
            samples.append(end - start)
        if index and index % rate == 0:
            rss = [max(peak, group_rss(group_usage(pids))) for peak, pids in zip(rss, groups)]
    remaining = (origin + duration - time.monotonic_ns()) / 1e9
    if remaining > 0 and stop is None:
        time.sleep(remaining)
    elapsed = (time.monotonic_ns() - origin) / 1e9
    final_usage = [group_usage(pids) for pids in groups]
    rss = [max(peak, group_rss(final)) for peak, final in zip(rss, final_usage)]
    # Only processes alive at both ends contribute; the fixture, agent and watchdog always are.
    ticks = [sum(final[pid][0] - before[pid][0] for pid in before if pid in final)
             for final, before in zip(final_usage, usage)]
    return samples, {"start_ns": origin, "elapsed": elapsed, "hits": len(samples), "requested_seconds": seconds,
                     "requested_hits": count, "cpu_ticks": ticks, "peak_rss_bytes": rss}


def bpf_objects():
    return {kind: {entry["id"] for entry in json.loads(subprocess.check_output(["bpftool", "-j", kind, "show"]))}
            for kind in ("map", "prog", "link")}


def workload(live, rate, windows, attached, pair, batch_size=1, field=ENTRY):
    last_end = None
    series = []
    all_samples = array.array("Q")
    for seconds in windows:
        session = live.inspect(field) if attached else None
        samples, segment = traffic(live, rate, seconds, batch_size=batch_size,
                                  fixed_deadline=os.environ.get("ALD_PERFORMANCE_MODE") == "diagnostic")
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
            if "condition" in field:
                segment["session"]["condition_unmatched"] = current["condition_unmatched"]
                if (current["condition_unmatched"] != segment["hits"] or current["events"]
                        or current["captured"] or current["dropped"]):
                    raise RuntimeError(f"conditional benchmark truth mismatch: {segment}")
            if any(e["result"]["status"] != "captured" or not live.valid_sample(e["result"]["value"], segment["hits"])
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
    if live.agent is not None and (exit_status := live.agent.poll()) is not None:
        raise RuntimeError(f"agent exited during {pair}: {exit_status}")
    return stats


WARMUP_SECONDS = int(os.environ.get("ALD_WARMUP_SECONDS", "10"))
PAIRS = 5
# PRD NFR-03 / section 9.2: one uninterrupted session at the highest sampling rate that does not
# exhaust the 100-event budget within 30 s at 1,000 hits/s. The TTL is the 30 s hard limit and
# starts at attach, before the window; the window ends 1 s earlier so that the final status call
# can still observe the session attached.
SAMPLE_PERCENT = 0.25
SESSION_TTL_SECONDS = 30
WINDOW_SECONDS = 29
MAX_EVENTS = 100


# Frozen candidate for the first direct Linux baseline. Never select it from probed results.
REFERENCE_ITERATIONS = 50_000
PROPOSED_CPU_LIMIT_US = 5.0


def cpu_us_per_hit(workload, clock_ticks):
    spans = workload["segments"]
    ticks = sum(sum(s["cpu_ticks"]) for s in spans)
    return 1_000_000 * ticks / clock_ticks / sum(s["hits"] for s in spans)


def window_complete(rate, segment):
    """Requested count sent and the offered rate sustained within 1% (a real shortfall, not a loop artefact)."""
    return segment["hits"] == segment["requested_hits"] and segment["hits"] / segment["elapsed"] >= 0.99 * rate


def main(live_fixture=None, field=ENTRY):
    mode = os.environ.get("ALD_PERFORMANCE_MODE", "release")
    if mode not in ("hosted", "release", "diagnostic"):
        raise ValueError("unknown performance mode")
    jit = Path("/proc/sys/net/core/bpf_jit_enable")
    emit("ENV", {"performance_mode":mode,"reference_iterations":REFERENCE_ITERATIONS,"proposed_cpu_limit_us":PROPOSED_CPU_LIMIT_US,"bpf_jit_enable":jit.read_text().strip() if jit.exists() else None,"kernel":os.uname().release,"arch":os.uname().machine,
         "cpu":next(s for s in Path("/proc/cpuinfo").read_text().splitlines() if s.startswith("model name")),
         "toolchain":Path("toolchain.txt").read_text(),
         "bpf":subprocess.check_output(["bpftool","version"],text=True).strip(),
         "sha256":{p:hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in ((live_fixture.binary if live_fixture else "ald-fixture"),"ald-agent","ald-ebpf")},
         "clock_ticks_per_second":os.sysconf("SC_CLK_TCK"),"cpu_groups":["fixture","agent and watchdog"],
         "sample_percent":SAMPLE_PERCENT,"warmup_seconds":WARMUP_SECONDS,"optimization":"release opt-level=3 debuginfo=2 strip=none"})
    with live_fixture or Live(sample=SAMPLE_PERCENT, fixture_args=("--work-iterations", str(REFERENCE_ITERATIONS))) as live:
        # A just-detached probe can still be visible while kernel reclamation finishes.
        # Take the baseline before warm-up or any measurement creates a probe.
        objects = bpf_objects()
        traffic(live, 1000, WARMUP_SECONDS, fixed_deadline=mode == "diagnostic")
        warmup = live.inspect(field, count=MAX_EVENTS, ttl=SESSION_TTL_SECONDS)
        traffic(live, 1000, WARMUP_SECONDS, fixed_deadline=mode == "diagnostic")
        finished = live.cli("cancel", warmup)
        if not finished["probe_detached"] or not finished["captured"]:
            raise RuntimeError("probed warm-up failed")
        passed = run_pairs(live, field, mode, include_condition=live_fixture is None)
        stress_base = workload(live, 10000, [3], False, "stress_baseline", field=field)
        stress = workload(live, 10000, [3], True, "stress", field=field)
        recovery = workload(live, 10000, [3], False, "recovery", field=field)
        # The kernel frees BPF objects asynchronously after the last FD closes.
        deadline = time.monotonic() + 5
        while (after := bpf_objects()) != objects and time.monotonic() < deadline:
            time.sleep(0.1)
        clean = after == objects
        emit("STRESS", {"baseline_hz":stress_base["achieved_hz"],"achieved_hz":stress["achieved_hz"],
                        "post_detach_hz":recovery["achieved_hz"],"reclaimed_objects":clean})
        if not clean:
            emit("BPF_OBJECT_DIFF", {kind: {"extra": sorted(after[kind] - objects[kind]),
                                            "missing": sorted(objects[kind] - after[kind])} for kind in objects})
            for kind in objects:
                print(subprocess.check_output(["bpftool", kind, "show"], text=True), flush=True)
            print("agent exit status", live.agent.poll(), flush=True)
            raise RuntimeError("stress run retained kernel resources")
        if live.agent is not None and (exit_status := live.agent.poll()) is not None:
            raise RuntimeError(f"agent exited before performance gate: {exit_status}")
        if not passed:
            raise SystemExit(1)


def run_pairs(live, field, mode, *, include_condition):
    passed = paired_windows(live, field, mode)
    if include_condition:
        never = {**field, "condition": {"op": "<", "value": 0}}
        # FR-210 is informational under PRD §5.4.
        paired_windows(live, never, mode, never=True)
    return passed


def paired_windows(live, field, mode, never=False):
    increments = {key: [] for key in ("cpu_percent", "p95_ns", "p99_ns")}
    extra_costs = []
    sufficient = True
    for index in range(PAIRS):
        observations = {}
        pair = f"never-{index}" if never else index
        for attached in (bool(index % 2), not bool(index % 2)):
            # The probed side attaches one session before the window and checks it after.
            observations[attached] = workload(live, 1000, [WINDOW_SECONDS], attached, pair, field=field)
        base, probe = observations[False], observations[True]
        deltas = {}
        for key in increments:
            deltas[key] = (probe[key] / base[key] - 1)*100 if base[key] else None
            if deltas[key] is not None:
                increments[key].append(deltas[key])
        segment, = probe["segments"]
        session = segment["session"]
        # Any early end (event budget, TTL, drops, protection) makes the pair insufficient. The agent
        # notices a spent budget only at its next poll, so "still attached" alone is not enough: the
        # session must end by our cancel, with budget left and no drops.
        pair_ok = (window_complete(1000, base["segments"][0]) and window_complete(1000, segment)
                   and segment["attached_after_load"] and session["reason"] == "cancelled"
                   and (session["captured"] == 0 if never else 0 < session["captured"] < MAX_EVENTS) and session["dropped"] == 0)
        sufficient &= pair_ok
        baseline_us = cpu_us_per_hit(base, os.sysconf("SC_CLK_TCK"))
        extra_us = cpu_us_per_hit(probe, os.sysconf("SC_CLK_TCK")) - baseline_us
        extra_costs.append(extra_us)
        emit("CONDITION_PAIR" if never else "PAIR", {"baseline_cpu_us_per_hit":baseline_us, "extra_cpu_us_per_hit":extra_us,"pair":pair,"increase_percent":deltas,
                      "absolute_cpu_increase_points":probe["cpu_percent"]-base["cpu_percent"],
                      "achieved_hz":{"baseline":base["achieved_hz"],"probed":probe["achieved_hz"]},
                      "captured":session["captured"],"dropped":session["dropped"],"stop_reason":session["reason"],
                      "attached_for_whole_window":segment["attached_after_load"],"sufficient":pair_ok})
    summary = {k:{"median":statistics.median(v),"worst":max(v)} for k,v in increments.items() if v}
    emit("CONDITION_SUMMARY" if never else "PAIRED_SUMMARY", {"extra_cpu_us_per_hit":{"median":statistics.median(extra_costs),"worst":max(extra_costs)},"requested_traffic_and_attachment":sufficient,"increase_percent":summary,
                            "warmup_seconds":WARMUP_SECONDS,"pairs":PAIRS,"window_seconds":WINDOW_SECONDS,
                            "session_ttl_seconds":SESSION_TTL_SECONDS,"sample_percent":SAMPLE_PERCENT,
                            "max_events":MAX_EVENTS,"offered_hz":1000,
                            "sample_windows":"one uninterrupted session per probed side, attached before the window"})

    limits = {"cpu_percent":5, "p95_ns":5, "p99_ns":10}
    thresholds = {key: len(increments[key]) == PAIRS and max(increments[key]) <= limit
                  for key,limit in limits.items()}
    absolute_ok = max(extra_costs) < PROPOSED_CPU_LIMIT_US
    emit("CONDITION_GATE" if never else "PERFORMANCE_GATE", {"absolute_cpu_cost_ok":absolute_ok,"thresholds":thresholds,"traffic_and_attachment":sufficient,
                              "guest_hardware":os.uname().machine})
    return sufficient and (mode != "release" or (all(thresholds.values()) and absolute_ok))


if __name__ == "__main__":
    main()
