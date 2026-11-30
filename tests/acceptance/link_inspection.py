"""Show which BPF link type the release agent uses and whether another process's hits are ignored.

The 6.6 kernel's bpf_link_info has no uprobe_multi pid field, so the link dump cannot prove PID
scoping. The behavioural part does: a second process runs the same executable (so the same inode)
and its calls must produce no event for the session attached to the first process.
"""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess

from live import ENTRY, TARGET, Live, unprivileged

BPF_LINK_TYPE_UPROBE_MULTI = 12


def link_type(link_id):
    # Linux 6.6 x86-64 bpf_link_get_fd_by_id and bpf_obj_get_info_by_fd; the common header is type, id, prog_id.
    libc = ctypes.CDLL(None, use_errno=True)
    id_attr = ctypes.create_string_buffer(struct.pack("=III", link_id, 0, 0))
    fd = libc.syscall(321, 30, ctypes.byref(id_attr), 12)
    if fd < 0:
        raise OSError(ctypes.get_errno(), "BPF_LINK_GET_FD_BY_ID")
    try:
        buf = ctypes.create_string_buffer(128)
        attr = ctypes.create_string_buffer(struct.pack("=IIQ", fd, len(buf), ctypes.addressof(buf)))
        if libc.syscall(321, 15, ctypes.byref(attr), 16) < 0:
            raise OSError(ctypes.get_errno(), "BPF_OBJ_GET_INFO_BY_FD")
        return struct.unpack_from("=III", buf.raw)[0]
    finally:
        os.close(fd)


def main():
    with Live(sample=100) as live:
        other = subprocess.Popen(["./ald-fixture"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 **unprivileged(TARGET))
        try:
            session = live.inspect(ENTRY, count=100, ttl=30)
            links = json.loads(subprocess.check_output(["bpftool", "-j", "link", "show"]))
            print("BPFTOOL_LINKS", json.dumps(links))
            print("FIXTURE_PID", live.fixture.pid, "OTHER_PID", other.pid)
            print("PROBE_SHA256", hashlib.sha256(Path("ald-ebpf").read_bytes()).hexdigest())
            kinds = [link_type(link["id"]) for link in links]
            assert kinds.count(BPF_LINK_TYPE_UPROBE_MULTI) == 1, links
            print("BPF_LINK_TYPE_UPROBE_MULTI", json.dumps({"count": 1, "pid_reported_by_kernel": False,
                  "note": "Linux 6.6 does not expose the uprobe_multi PID in link info"}))
            # Same inode, different process: none of these may be captured.
            for n in range(1000, 1010):
                other.stdin.write(f"{n}\n".encode())
                other.stdin.flush()
                assert other.stdout.readline().decode().strip() == f"{n},{n - 50},{17 * n - 847}"
            assert [live.hit(n) for n in range(10, 15)] == [f"{n},{n - 50},{17 * n - 847}" for n in range(10, 15)]
            final = live.cli("cancel", session)
            values = [e["result"]["value"] for e in final["events"]]
            assert final["probe_detached"] and values == [10, 11, 12, 13, 14] and final["dropped"] == 0, final
            print("PID_SCOPE_BEHAVIOUR", json.dumps({"other_process_calls": 10, "target_calls": 5, "captured_values": values}))
        finally:
            other.kill()
            other.wait()


if __name__ == "__main__":
    main()
