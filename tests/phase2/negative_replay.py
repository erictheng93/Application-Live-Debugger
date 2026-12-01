"""Challenge the Phase 2 checker with independent mutations of a known-good capture."""
import gzip
import json
import sys
from copy import deepcopy
from contextlib import contextmanager

from web_truth import CANARIES, FINGERPRINTS, check, encode, scan


def replay(path):
    with gzip.open(path, "rt") as archive:
        original = [json.loads(line) for line in archive]
    audit = original.pop()
    scan(encode(audit))
    baseline, _ = check(original)
    assert all(audit["summary"][k] == v for k, v in baseline.items())

    @contextmanager
    def mutation(name, reason, count=None):
        records = deepcopy(original)
        yield records
        try:
            check(records)
        except AssertionError as err:
            detail = err.args[0] if err.args else None
            if count is None:
                assert detail == reason, (name, detail)
            else:
                assert isinstance(detail, dict) and detail[reason] == count, (name, detail)
            result = reason if count is None else f"{reason}={count}"
            print(f"{name} rejected ({result})")
        else:
            raise AssertionError(f"accepted mutated capture: {name}")

    with mutation("swapped request IDs", "cross_request_mismatches", 2) as records:
        events = records[0]["sessions"]["http"]["events"]
        values = (event["result"]["value"] for event in events)
        a, b = [v for v in values if v["request_id"] is not None][:2]
        assert a["request_id"] != b["request_id"]
        a["request_id"], b["request_id"] = b["request_id"], a["request_id"]

    with mutation("constant SQL fingerprint", "mismatches", baseline["fingerprints"][FINGERPRINTS[1]]) as records:
        for record in records:
            if "sql" in record["sessions"]:
                for event in record["sessions"]["sql"]["events"]:
                    event["result"]["value"]["query_fingerprint"] = FINGERPRINTS[0]

    # Keep the snapshot count consistent to exercise receipt matching itself.
    with mutation("deleted event", "missing", 1) as records:
        snap = records[0]["sessions"]["sync"]
        snap["events"].pop()
        snap["captured"] -= 1

    with mutation("duplicate event", "duplicates", 1) as records:
        snap = records[0]["sessions"]["sync"]
        snap["events"].append(snap["events"][0])
        snap["captured"] += 1

    with mutation("private capture field", "private data in capture surface") as records:
        records[0]["sessions"]["http"]["events"][0]["header"] = CANARIES[0]


if __name__ == "__main__":
    replay(sys.argv[1])
