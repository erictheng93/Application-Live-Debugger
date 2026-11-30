"""Verify the fixture side of the capture truth table on any compatible runner.

Pass the fixture executable or a runner command ending in the fixture.
"""

import subprocess
import sys


def main(command):
    if not command:
        raise SystemExit("usage: fixture_truth.py COMMAND [ARGS...]")
    sequences = [*range(100), 2**32 - 1]
    inputs = "".join(f"{sequence}\n" for sequence in sequences)
    result = subprocess.run(
        command, input=inputs, text=True, capture_output=True, timeout=30, check=True
    )
    expected = [
        f"{sequence},{sequence - 50},{sequence * 17 - 847}" for sequence in sequences
    ]
    if result.stdout.splitlines() != expected:
        raise SystemExit("fixture truth table mismatch")
    print(f"Matched {len(expected)} fixture outputs")


if __name__ == "__main__":
    main(sys.argv[1:])
