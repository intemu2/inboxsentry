#!/usr/bin/env python3
"""CLI verifier for InboxSentry audit traces."""

import sys
from pathlib import Path

# Bootstrap src/ relative to this script so PYTHONPATH is not required.
sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from inboxsentry.audit import AuditTrail  # noqa: E402


def main() -> None:
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <trace.jsonl> [trace2 ...]", file=sys.stderr)
        sys.exit(2)

    all_ok = True
    for path in sys.argv[1:]:
        ok, bad_seq, count = AuditTrail.verify_file(path)
        if ok:
            print(f"OK {path} {count} entries")
        else:
            print(f"FAIL {path} at seq {bad_seq}")
            all_ok = False

    sys.exit(0 if all_ok else 1)


if __name__ == "__main__":
    main()
