"""NFR-04 guest test on the approved fixture with normal and stalled ring consumption."""
import array
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import math
import os
import signal
import subprocess
import threading
import time

from benchmark import emit, traffic, workload
from live import ENTRY, Live


def objects():
    return {kind: {item['id'] for item in json.loads(subprocess.check_output(['bpftool', '-j', kind, 'show']))}
            for kind in ('link', 'prog', 'map')}


def sustained(live):
    # Traffic continues through admission, status checks, detach and renewal.
    stop = threading.Event()
    windows = []
    exposure = 0
    response_times = array.array("Q")
    active_times = array.array("Q")
    with ThreadPoolExecutor(max_workers=1) as pool:
        load = pool.submit(traffic, live, 10000, 180, stop, 20, response_times)
        try:
            while exposure < 30 and not load.done():
                session = live.inspect(ENTRY)
                start = time.monotonic_ns()
                first = len(response_times)
                time.sleep(0.4)
                limit = len(response_times)
                end = time.monotonic_ns()
                status = live.cli("status", session)
                verified = not status["probe_detached"]
                if verified:
                    status = live.cli("cancel", session)
                assert status["probe_detached"] and status["captured"] > 0, status["reason"]
                windows.append({"session_id":session, "start_ns":start, "end_ns":end,
                                "verified":verified, "reason":status["reason"],
                                "captured":status["captured"], "dropped":status["dropped"]})
                if verified:
                    exposure += (end - start) / 1e9
                    # Discard one batch that could already be in flight at the lower bound.
                    active_times.extend(response_times[first + 20:limit])
        finally:
            stop.set()
        samples, stats = load.result()
    if exposure < 30 or windows[-1]["end_ns"] > stats["start_ns"] + stats["elapsed"] * 1e9:
        raise RuntimeError("continuous traffic did not cover 30 seconds of verified attachment")
    latencies = sorted(samples)
    verified_latencies = sorted(active_times)
    if not verified_latencies:
        raise RuntimeError("no verified responses while attached")
    emit("STRESS_SESSIONS", windows)
    emit("STRESS_WINDOW", {"pair":"active", "achieved_hz":stats["hits"] / stats["elapsed"],
         "requested_hz":10000, "load_seconds":stats["elapsed"], "verified_attached_seconds":exposure,
         "cpu_percent":sum(stats["cpu_ticks"]) / os.sysconf("SC_CLK_TCK") / stats["elapsed"] * 100,
         "p95_ns":latencies[math.ceil(len(latencies) * .95) - 1],
         "p99_ns":latencies[math.ceil(len(latencies) * .99) - 1], "peak_rss_bytes":stats["peak_rss_bytes"],
         "verified_response_hz_lower_bound":len(active_times) / exposure,
         "verified_p95_ns":verified_latencies[math.ceil(len(active_times) * .95) - 1],
         "verified_p99_ns":verified_latencies[math.ceil(len(active_times) * .99) - 1],
         "drops":sum(w["dropped"] for w in windows)})


def run():
    initial = objects()
    emit('STRESS_ARTIFACTS', {p: hashlib.sha256(Path(p).read_bytes()).hexdigest()
                              for p in ('ald-agent', 'ald-fixture', 'ald-ebpf')})
    with Live(sample=1, fields=[ENTRY]) as live:
        # Exclude one-time symbol resolution before sampling long-lived process CPU and RSS.
        live.cli("resolve", request=ENTRY)
        for name in ('baseline', 'active', 'recovery'):
            if name == 'active':
                sustained(live)
                continue
            stats = workload(live, 10000, [30], False, name, batch_size=20)
            span, = stats['segments']
            emit('STRESS_WINDOW', {**{k:stats[k] for k in ('pair','achieved_hz','cpu_percent','p95_ns','p99_ns')},
                 'requested_hz':10000, 'load_seconds':span['elapsed'],
                 'peak_rss_bytes':span['peak_rss_bytes'], 'drops':0})
    with Live(sample=100, fields=[ENTRY]) as live:
        session = live.inspect(ENTRY)
        # A brief consumer pause makes backpressure reproducible on fast hosts.
        live.agent.send_signal(signal.SIGSTOP)
        try:
            _, load = traffic(live, 10000, 0.25, batch_size=20)
        finally:
            live.agent.send_signal(signal.SIGCONT)
        result = live.wait(session)
        assert result['reason'] == 'ring_pressure' and result['probe_detached'], result['reason']
        assert result['dropped'] > 0 and result['captured'] + result['dropped'] == 100
        assert load['hits'] >= 100 and live.hit(100) == '100,50,853'
        emit('STRESS_PRESSURE', {'reason':result['reason'], 'dropped':result['dropped'],
                                'captured':result['captured'], 'verified_responses':load['hits']})
    # The kernel frees BPF objects asynchronously after the last FD closes.
    deadline = time.monotonic() + 5
    while objects() != initial and time.monotonic() < deadline:
        time.sleep(0.1)
    if objects() != initial:
        raise RuntimeError('retained kernel objects after stress')
    emit('STRESS_CLEANUP', {'reclaimed_objects': True})


if __name__ == '__main__':
    run()
