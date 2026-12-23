"""Command line for probes, independent observation and the private receiver."""

import argparse
import json
import os
import sqlite3
import sys
import time
from contextlib import closing
from pathlib import Path

from .ledger import connect, emit, latest, liveness, overdue, record
from .model import GRACE, Facts
from .receiver import serve
from .splunk import ERRORS, Client, observe


def main() -> int:
    """Run one role. Return zero on success, one on a finding and two on operational errors."""
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("demo", help="compare monitors in a deterministic fault replay")
    for role, help_text in [
        ("receive", "serve private webhook and receipt API"),
        ("emit", "commit one expectation and send one HEC batch"),
        ("check", "observe a committed pair and append a verdict"),
        ("sweep", "check up to five overdue windows, oldest first"),
        ("watch", "verify scheduler and observer freshness independently"),
        ("preflight", "compare effective saved search settings"),
    ]:
        cmd = commands.add_parser(role, help=help_text)
        if role != "preflight":
            cmd.add_argument("--db", type=Path, required=True, help="external SQLite file")
        if role in {"emit", "check", "preflight", "sweep"}:
            cmd.add_argument(
                "--secrets", type=Path, required=True, help="private credential directory"
            )
        if role in {"emit", "sweep"}:
            cmd.add_argument(
                "--continuous", action="store_true", help="repeat at each minute boundary"
            )
        if role == "check":
            cmd.add_argument("--id", help="positive key (default most recent)")
            cmd.add_argument("--wait", action="store_true", help="wait through delivery grace")
        if role == "watch":
            cmd.add_argument(
                "--max-age", type=int, default=150, help="maximum heartbeat age in seconds"
            )
        if role == "receive":
            cmd.add_argument(
                "--bind", default="127.0.0.1", help="private bind address, port 8787"
            )
    args = parser.parse_args()
    if args.command == "demo":
        from .replay import report

        print(json.dumps(report(), indent=2))
        return 0
    if args.command == "receive":
        with serve(args.db, args.bind, 8787) as server:
            server.serve_forever()
        return 0
    if args.command == "watch":
        with closing(sqlite3.connect(args.db.resolve().as_uri() + "?mode=ro", uri=True)) as db:
            status = liveness(db, int(time.time()), args.max_age)
            print(json.dumps(status))
            return int(not status["alive"])
    client = Client(args.secrets)
    if args.command == "preflight":
        facts = Facts()
        drift = client.config(facts)
        print(json.dumps({"drift": drift, "revision": facts.version}))
        return int(bool(drift))
    with closing(connect(args.db)) as db:
        if args.command == "check":
            return _check(db, client, args.id, args.wait)
        while True:
            result = 0
            if args.command == "emit":
                try:
                    pair = emit(db, client.send, client.expected)
                    print(json.dumps({"id": pair.positive, "due": pair.due}), flush=True)
                except sqlite3.IntegrityError:
                    print(
                        "Window already scheduled. Inspect the existing expectation.",
                        file=sys.stderr,
                    )
                    result = 1
                except ERRORS as exc:
                    print(
                        f"HEC acceptance unconfirmed ({type(exc).__name__}). Check the ledger.",
                        file=sys.stderr,
                    )
                    result = 2
            else:
                for key in overdue(db, int(time.time())):
                    result = max(result, _check(db, client, key, False))
            if not args.continuous:
                return result
            time.sleep(60 - time.time() % 60)


def _check(db: sqlite3.Connection, client: Client, key: str | None, wait: bool) -> int:
    pair, source, size = latest(db, key)
    if wait:
        time.sleep(max(0, min(165, pair.due + GRACE - time.time() + 1)))
    started = int(time.time())
    verdict = record(db, pair, size, observe(client, pair, source), started)
    print(json.dumps(verdict), flush=True)
    return int(verdict["result"] != "shadow_pass")


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except (*ERRORS, sqlite3.Error) as exc:
        print(
            f"Operation failed ({type(exc).__name__}). Check permissions, TLS and service readiness.",
            file=sys.stderr,
        )
        sys.exit(2)
