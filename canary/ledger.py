"""Durable scheduling and independent probe evidence."""

import json
import secrets
import sqlite3
import time
from collections.abc import Callable
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .model import GRACE, VERSION, Facts, Pair, diagnose


def connect(path: Path) -> sqlite3.Connection:
    """Initialize an external ledger. The caller owns the connection."""
    db = sqlite3.connect(path)
    db.executescript("""
        CREATE TABLE IF NOT EXISTS expected (
            minute INTEGER PRIMARY KEY, sent INTEGER, positive TEXT UNIQUE, control TEXT UNIQUE,
            version TEXT, accepted INTEGER, size INTEGER
        );
        CREATE TABLE IF NOT EXISTS snapshot (
            minute INTEGER, observed INTEGER, started INTEGER, facts TEXT, verdict TEXT
        );
        CREATE INDEX IF NOT EXISTS finished ON snapshot(minute, started);
    """)
    return db


def emit(db: sqlite3.Connection, send: Callable[[bytes], None], version: str = VERSION) -> Pair:
    """Commit intent before emission and record acceptance only on HEC success.

    A unique window prevents concurrent writers or retries from duplicating a batch.
    Ambiguous sends deliberately leave the expected row open.
    """
    now = int(time.time())
    pair = Pair(now, secrets.token_hex(16), secrets.token_hex(16), version)
    payload = b"\n".join(json.dumps(e, separators=(",", ":")).encode() for e in pair.events())
    with db:
        db.execute(
            "INSERT INTO expected VALUES (?,?,?,?,?,NULL,?)",
            (now // 60, now, pair.positive, pair.control, pair.version, len(payload)),
        )
    send(payload)
    with db:
        db.execute(
            "UPDATE expected SET accepted=? WHERE minute=?", (int(time.time()), now // 60)
        )
    return pair


def latest(db: sqlite3.Connection, positive: str | None = None) -> tuple[Pair, int | None, int]:
    """Recover a committed expectation, even after an interrupted emission."""
    row = db.execute(
        """SELECT sent,positive,control,version,accepted,size FROM expected
           WHERE ? IS NULL OR positive=? ORDER BY minute DESC LIMIT 1""",
        (positive, positive),
    ).fetchone()
    if not row:
        raise ValueError("no matching expectation")
    return Pair(*row[:4]), row[4], row[5]


def record(
    db: sqlite3.Connection, pair: Pair, size: int, facts: Facts, started: int
) -> dict[str, Any]:
    """Append a bounded snapshot and return the same allowlisted evidence for review."""
    now = int(time.time())
    verdict = diagnose(pair, facts, started)
    data = asdict(facts)
    with db:
        db.execute(
            "INSERT INTO snapshot VALUES (?,?,?,?,?)",
            (pair.sent // 60, now, started, json.dumps(data), json.dumps(verdict)),
        )
    return {
        **verdict,
        "observed": now,
        "expected": asdict(pair),
        "hec_bytes": size,
        "facts": data,
    }


def overdue(db: sqlite3.Connection, now: int, limit: int = 5) -> list[str]:
    """Select oldest due slots missing a post-grace observation, even after restart."""
    return [
        row[0]
        for row in db.execute(
            """SELECT positive FROM expected e WHERE e.minute*60+120+?<=?
               AND NOT EXISTS (SELECT 1 FROM snapshot s WHERE s.minute=e.minute
                               AND s.started>=e.minute*60+120+?)
               ORDER BY minute LIMIT ?""",
            (GRACE, now, GRACE, limit),
        )
    ]


def liveness(db: sqlite3.Connection, now: int, max_age: int) -> dict[str, int | bool]:
    """Check scheduling and observer progress independently of Splunk or webhook health."""
    age = now - latest(db)[0].sent
    # Allow one sweep interval and time for bounded REST requests.
    stalled = bool(overdue(db, now - max_age, 1))
    return {
        "last_expectation_age": age,
        "observer_stalled": stalled,
        "alive": 0 <= age <= max_age and not stalled,
    }
