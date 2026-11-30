"""Measure count-only kernel uprobe dispatch on the registered fixture's C entry."""
from contextlib import contextmanager
import ctypes
import hashlib
import json
import os
from pathlib import Path
import statistics
import struct
import subprocess

from benchmark import PAIRS, SAMPLE_PERCENT, WINDOW_SECONDS, emit, workload
from live import Live


@contextmanager
def fixture_counter(live):
    if os.uname().machine != "x86_64":
        raise RuntimeError("Linux x86-64 perf ABI required")
    exe = Path(f"/proc/{live.fixture.pid}/exe")
    if not exe.samefile("./ald-fixture"):
        raise RuntimeError("unexpected fixture image")
    site = json.loads(subprocess.check_output(
        ["./ald-artifact", "./ald-fixture", "fixture_quantity", "sequence"]))
    pmu = int(Path("/sys/bus/event_source/devices/uprobe/type").read_text())
    name = ctypes.create_string_buffer(str(exe).encode())
    # struct perf_event_attr through config2. The kernel zero-fills newer tail fields.
    attrs = ctypes.create_string_buffer(72)
    struct.pack_into("<II", attrs, 0, pmu, len(attrs))
    struct.pack_into("<QQ", attrs, 56, ctypes.addressof(name), site["file_offset"])
    libc = ctypes.CDLL(None, use_errno=True)
    # __NR_perf_event_open, precise PID, any CPU, no group, PERF_FLAG_FD_CLOEXEC.
    fd = libc.syscall(298, ctypes.byref(attrs), live.fixture.pid, -1, -1, 8)
    if fd < 0:
        raise OSError(ctypes.get_errno(), "perf_event_open(fixture_quantity)")
    try:
        yield fd
    finally:
        os.close(fd)


def main():
    emit("FLOOR_ENV", {"arch":os.uname().machine, "kernel":os.uname().release,
                       "fixture_sha256":hashlib.sha256(Path("ald-fixture").read_bytes()).hexdigest(),
                       "toolchain":Path("toolchain.txt").read_text(),
                       "comparison":"count-only perf uprobe on fixture_quantity vs no uprobe",
                       "pairs":PAIRS, "window_seconds":WINDOW_SECONDS})
    increases = {key:[] for key in ("cpu_percent", "p95_ns", "p99_ns")}
    with Live(sample=SAMPLE_PERCENT) as live:
        workload(live, 1000, [1], False, "unattached_warmup")
        for pair in range(PAIRS):
            observations = {}
            for counted in (bool(pair % 2), not bool(pair % 2)):
                if counted:
                    with fixture_counter(live) as fd:
                        stats = workload(live, 1000, [WINDOW_SECONDS], False, f"kernel_uprobe_{pair}")
                        events, = struct.unpack("<Q", os.read(fd, 8))
                    if events != stats["segments"][0]["hits"]:
                        raise RuntimeError(f"perf count mismatch: {events} vs {stats['segments']}")
                else:
                    stats = workload(live, 1000, [WINDOW_SECONDS], False, f"no_uprobe_{pair}")
                observations[counted] = stats
            deltas = {key: 100 * (observations[True][key] / observations[False][key] - 1)
                      for key in increases}
            for key, value in deltas.items():
                increases[key].append(value)
            emit("TRAP_PAIR", {"pair":pair, "verified_kernel_hits":events, "increase_percent":deltas})
    emit("TRAP_SUMMARY", {key:{"median":statistics.median(values), "worst":max(values)}
                          for key,values in increases.items()})


if __name__ == "__main__":
    main()
