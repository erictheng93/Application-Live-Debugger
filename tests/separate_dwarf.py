"""FR-113: use only host-pinned DWARF, with probes bound to the deployed inode."""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import time

from live import Live, ENTRY, LOCAL, RETURN
from parser_guard import sections, load_offset
from session_e2e import Mcp, bpf_objects

DEBUG = Path("fixture.debug").absolute()
ORIGINAL = Path("ald-fixture")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Paired(Live):
    def __init__(self, binary, debug=DEBUG, error=None, *, pin=None, wrong_site=False, **kwargs):
        super().__init__(fixture="./" + binary, **kwargs)
        self.debug = debug
        self.registration_error = error
        self.pin = pin
        self.wrong_site = wrong_site

    def start_agent(self):
        policy = json.loads(self.policy.read_text())
        approval = policy["applications"][0]["approval"]
        if self.debug:
            approval["debug_file"] = {"path": str(self.debug), "sha256": self.pin or digest(self.debug)}
        if self.wrong_site:
            other = json.loads(Path("other.ald-build.json").read_text())
            sites = approval["build_evidence"]["distinct_functions"]
            pc = other["distinct_functions"]["fixture_quantity"]
            assert sites["fixture_quantity"] != pc
            sites["fixture_quantity"] = pc
        self.policy.write_text(json.dumps(policy))
        super().start_agent()


def capture(binary, debug):
    code = Path(binary).read_bytes()
    original = ORIGINAL.read_bytes()
    results = []
    with Paired(binary, debug) as live:
        assert os.path.samefile(f"/proc/{live.fixture.pid}/exe", binary)
        for field, truth in [(ENTRY, lambda n: n), (LOCAL, lambda n: (n-50)*17), (RETURN, lambda n: n*17-847)]:
            resolved = live.cli("resolve", request=field)
            offset, = load_offset(code, resolved["pc"])
            source, = load_offset(original, resolved["pc"])
            assert code[offset:offset+8] == original[source:source+8]
            session = live.inspect(field)
            # x86-64 uprobes install INT3 in the mapped target, leaving the file unchanged.
            for row in Path(f"/proc/{live.fixture.pid}/maps").read_text().splitlines():
                span, perms, base, _, inode, *_ = row.split()
                lo, hi = (int(x, 16) for x in span.split("-"))
                address = lo + offset - int(base, 16)
                if "x" in perms and int(inode) == os.stat(binary).st_ino and lo <= address < hi:
                    with open(f"/proc/{live.fixture.pid}/mem", "rb") as mem:
                        mem.seek(address)
                        assert mem.read(1) == b"\xcc" and code[offset] != 0xcc, field
                    break
            else:
                raise AssertionError("no executable mapping for probe offset")
            for i in range(100):
                assert live.valid_response(i, live.hit(i))
                if i in (24, 49, 74):
                    deadline = time.monotonic() + 4
                    while len(live.cli("status", session)["events"]) < i+1:
                        assert time.monotonic() < deadline
            status = live.wait(session)
            assert status["captured"] == 100 and not status["dropped"], status
            values = [e["result"] for e in status["events"]]
            assert values == [{"status": "captured", "value": truth(n)} for n in range(100)]
            results.append((resolved, values))
        log = (live.root / "audit.jsonl").read_text()
        if debug:
            assert str(debug) not in log
            records = [json.loads(row)["record"]["detail"] for row in log.splitlines()]
            assert {r["action"] for r in records} == {"register", "attach", "stop"}
            for r in records:
                approval = r.get("approval", r)
                assert approval["sha256"] == digest(Path(binary)) and approval["debug_sha256"] == digest(debug)
    print("FR-113", binary, "300 captures passed")
    return results


def check_precedence():
    # Both sources are valid. Only the embedded DWARF knows the renamed parameter.
    elf = bytearray(ORIGINAL.read_bytes())
    start, size = sections(elf)[".debug_str"]
    strings = elf[start:start+size]
    assert strings.count(b"sequence\0") == 1
    elf[start:start+size] = strings.replace(b"sequence\0", b"embedded\0")
    target = Path("two-sources")
    target.write_bytes(elf)
    target.chmod(0o755)
    evidence = json.loads(Path("ald-fixture.ald-build.json").read_text())
    evidence["sha256"] = digest(target)
    Path("two-sources.ald-build.json").write_text(json.dumps(evidence))
    embedded = dict(ENTRY, variable="embedded")
    fields = [ENTRY, embedded]
    with Paired(target.name, None, fields=fields) as live:
        assert live.cli("resolve", request=embedded)["type"] == "u32"
        live.cli("resolve", request=ENTRY, error="unavailable")
    snapshot = Path("snapshot.debug").absolute()
    snapshot.write_bytes(DEBUG.read_bytes())
    with Paired(target.name, snapshot, fields=fields) as live:
        # In-place mutation defeats merely holding the original file descriptor.
        snapshot.write_bytes(b"changed")
        snapshot.unlink()
        snapshot.symlink_to(DEBUG)
        live.cli("resolve", request=embedded, error="unavailable")
        mcp = Mcp(live)
        try:
            assert mcp.tool("resolve_variable", ENTRY) == live.cli("resolve", request=ENTRY)
            for key, value in [("debug_file", {"path": str(DEBUG)}), ("debug_sha256", digest(DEBUG))]:
                request = {**ENTRY, key: value}
                live.cli("inspect", request=request, error="invalid_request")
                reply = mcp.request("tools/call", {"name": "inspect_variable", "arguments": request})
                assert reply["error"]["message"] == "invalid_request", reply
            session = mcp.tool("inspect_variable", {**ENTRY, "max_events": 1})["session_id"]
            live.hit(123)
            assert live.wait(session)["events"][0]["result"]["value"] == 123
        finally:
            mcp.close()
    print("FR-113 external DWARF precedence, pinned snapshot and CLI/MCP passed")


def check_failures():
    def reject(path, error, pin=None, binary="ald-fixture"):
        with Paired(binary, path, error, pin=pin) as live:
            live.cli("inspect", request=ENTRY, error="unregistered_target")
            assert not bpf_objects()["link"], error
        print("FR-113 rejected", path, error)

    # A matching .gnu_debuglink, local file and system store must not authorize a lookup.
    store = Path("/usr/lib/debug/work")
    store.mkdir(parents=True, exist_ok=True)
    system = store / DEBUG.name
    system.write_bytes(DEBUG.read_bytes())
    libc = ctypes.CDLL(None)
    watch = libc.inotify_init1(os.O_CLOEXEC)
    assert watch >= 0
    for path in (DEBUG, system):
        assert libc.inotify_add_watch(watch, os.fsencode(path), 0x20) >= 0  # IN_OPEN
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        os.environ["DEBUGINFOD_URLS"] = f"http://127.0.0.1:{server.getsockname()[1]}"
        reject(None, "no_debug_info", binary="strip-debug")
        del os.environ["DEBUGINFOD_URLS"]
        assert not select.select([watch, server], [], [], 0)[0], "unexpected symbol discovery"
    os.close(watch)
    reject(DEBUG, "build_mismatch", "0"*64)
    reject(Path("absent").absolute(), "read_failed", digest(DEBUG))
    link = Path("link.debug").absolute()
    link.symlink_to(DEBUG)
    reject(link, "unauthorized")
    bad = Path("bad.debug").absolute()
    bad.write_bytes(DEBUG.read_bytes())
    bad.chmod(0o666)
    reject(bad, "unauthorized")
    bad.chmod(0o644)
    reject(Path("strip-all").absolute(), "no_debug_info")
    other = Path("other.debug").absolute()
    subprocess.run(["objcopy", "--only-keep-debug", "other", other], check=True)
    reject(other, "build_mismatch")
    dwo, = Path(".").glob("skeleton.*.dwo")
    for split in (Path("skeleton"), dwo, Path("packed.dwp")):
        reject(split.absolute(), "unsupported_debug_format")
    for option in ["--remove-section=.note.gnu.build-id", "--rename-section=.text=.wrong",
                   "--compress-debug-sections=zlib", "--compress-debug-sections=zlib-gnu"]:
        subprocess.run(["objcopy", option, DEBUG, bad], check=True)
        reject(bad, "build_mismatch" if "build-id" in option or ".text" in option else "unsupported_debug_format")
    data = DEBUG.read_bytes()
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", data)
    index = list(sections(data)).index(".text")
    for field in (16, 32):  # sh_addr, sh_size
        changed = bytearray(data)
        changed[header[6] + index * header[11] + field] ^= 1
        bad.write_bytes(changed)
        reject(bad, "build_mismatch")
    changed = bytearray(data)
    start, _ = sections(data)[".debug_info"]
    changed[start:start+4] = b"\xfe\xff\xff\xff"
    bad.write_bytes(changed)
    reject(bad, "malformed_dwarf")
    with bad.open("wb") as f:
        f.truncate(256 * 1024 * 1024 + 1)
    reject(bad, "resolver_limit", "0"*64)
    with Paired("strip-all", wrong_site=True) as live:
        for command in ("resolve", "inspect"):
            live.cli(command, request=ENTRY, error="ambiguous_symbol")
        assert not bpf_objects()["link"]
    print("FR-113 foreign entry PC on --strip-all rejected as ambiguous_symbol")


def main():
    assert int(Path("/proc/sys/kernel/randomize_va_space").read_text()) > 0
    check_failures()
    check_precedence()
    expected = capture("ald-fixture", None)
    for binary in ("strip-debug", "strip-all"):
        assert capture(binary, DEBUG) == expected


if __name__ == "__main__":
    main()
