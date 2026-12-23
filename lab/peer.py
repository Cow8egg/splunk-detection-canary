"""Inject an unrelated, controlled shipment into the same window and return its opaque key."""

import json
import secrets
from contextlib import closing
from pathlib import Path

from canary.ledger import connect, latest
from canary.splunk import Client


def main() -> None:
    """Send an independent four-deferral history to test coexistence in a multi-ID result."""
    with closing(connect(Path("/tmp/expected.sqlite"))) as db:
        pair = latest(db)[0]
    key = secrets.token_hex(16)
    events = [
        {
            "time": pair.sent,
            "sourcetype": "dispatch:json",
            "index": "dispatch_lab",
            "event": {"parcel": key, "attempt": attempt, "status": "deferred"},
        }
        for attempt in range(1, 5)
    ]
    Client(Path("/tmp/private")).send(b"\n".join(json.dumps(e).encode() for e in events))
    print(key)


if __name__ == "__main__":
    main()
