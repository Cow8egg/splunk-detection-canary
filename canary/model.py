"""Small, auditable evidence model shared by live checks and fault replays."""

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

APP = "dispatch_monitor"
RULE = "ParcelDeferrals"
ALERT = "http://receipt:8787/alert"
ID = re.compile("[0-9a-f]{32}")
SID = re.compile(r"scheduler_[a-zA-Z0-9_.-]{1,250}")
INGEST = 45
GRACE = 40
SKEW = 5
FILE = Path(__file__).resolve().parents[1] / "splunk" / APP / "default" / "savedsearches.conf"
SPL = FILE.read_text().split("search = ", 1)[1].splitlines()[0]
POLICY = {
    "search": SPL,
    "cron_schedule": "* * * * *",
    "is_scheduled": "1",
    "disabled": "0",
    "dispatch.earliest_time": "-2m@m",
    "dispatch.latest_time": "-1m@m",
    "alert.digest_mode": "1",
    "alert.suppress": "0",
    "actions": "webhook",
    "action.webhook.param.url": ALERT,
    "alert_type": "number of events",
    "alert_comparator": "greater than",
    "alert_threshold": "0",
    "alert_condition": "",
}


def revision(policy: dict[str, Any]) -> str:
    """Version the reviewed effective settings without persisting REST content."""
    selected = {}
    for key in POLICY:
        value = policy.get(key, "")
        if isinstance(value, bool):
            value = int(value)
        selected[key] = str(value).strip()
    return hashlib.sha256(json.dumps(selected, sort_keys=True).encode()).hexdigest()


VERSION = revision(POLICY)


def job_key(sid: str) -> str:
    """Keep scheduler identity joinable without retaining the owner embedded in its SID."""
    if not SID.fullmatch(sid):
        raise ValueError("invalid scheduler SID")
    return hashlib.sha256(sid.encode()).hexdigest()


def manifest(rows: list[dict[str, Any]]) -> tuple[str, ...]:
    """Accept an empty job or one complete manifest, rejecting partial attribution."""
    if not rows:
        return ()
    if len(rows) != 1:
        raise ValueError("ambiguous result set")
    ids = rows[0]["manifest"].split(",")
    if (
        str(len(ids)) != str(rows[0]["matched"])
        or len(ids) > 100
        or len(ids) != len(set(ids))
        or not all(ID.fullmatch(item) for item in ids)
    ):
        raise ValueError("invalid or truncated manifest")
    return tuple(sorted(ids))


@dataclass(frozen=True)
class Pair:
    """Expected event time and opaque correlation keys for one minute window."""

    sent: int
    positive: str
    control: str
    version: str = VERSION

    @property
    def due(self) -> int:
        """Return the sole eligible scheduled time (UTC epoch seconds)."""
        return self.sent // 60 * 60 + 120

    def events(self) -> list[dict[str, Any]]:
        """Construct two ordinary histories with no role or bypass fields."""
        return [
            {
                "time": self.sent,
                "index": "dispatch_lab",
                "sourcetype": "dispatch:json",
                "event": {
                    "parcel": key,
                    "attempt": attempt,
                    "status": "accepted"
                    if key == self.control and attempt == 3
                    else "deferred",
                },
            }
            for attempt in range(1, 4)
            for key in (self.positive, self.control)
        ]


@dataclass
class Facts:
    """One snapshot. None represents absent evidence, never verified absence."""

    source: int | None = None
    indexed: int | None = None
    ingest_checked: bool = False
    malformed_events: bool = False
    version: str | None = None
    job: str | None = None
    sid: str | None = None
    dispatched: int | None = None
    window: tuple[int, int] | None = None
    matches: tuple[str, ...] | None = None
    action: bool | None = None
    received: list[int] = field(default_factory=list)
    receiver_up: bool | None = None
    inconsistent: bool = False
    skew: bool = False
    gaps: list[str] = field(default_factory=list)
    scan_count: int | None = None
    search_ms: int | None = None
    action_source: str | None = None


def diagnose(pair: Pair, f: Facts, now: int) -> dict[str, Any]:
    """Report the narrowest supported handoff and preserve competing explanations."""
    findings: list[str] = []
    waiting = now < pair.due + GRACE
    last = "expected"
    if f.source is not None:
        last = "hec_accepted"
    if f.indexed is not None:
        last = "indexed_pair"
    if f.job == "complete" and f.indexed is not None:
        last = "job_complete"
    positive = f.matches is not None and pair.positive in f.matches
    if positive:
        last = "positive_match"
        if f.action:
            last = "action_invoked" if f.action_source == "sendmodalert" else "action_selected"
        if f.received:
            last = "receiver"

    if f.source is None:
        findings.append("source")
    if (
        f.source is not None
        and f.indexed is None
        and f.ingest_checked
        and now >= pair.sent + INGEST
    ):
        findings.append("ingestion")
    if f.indexed is not None:
        if f.dispatched is not None and f.indexed > f.dispatched:
            findings.append("late_arrival")
        elif f.indexed > pair.sent + INGEST:
            findings.append("ingestion")
    if f.job in {"skipped", "partial", "failed"}:
        findings.append("execution")
    if f.window is not None and not (f.window[0] <= pair.sent < f.window[1]):
        findings.append("window")
    if f.malformed_events:
        findings.append("event_shape")
    if f.version is not None and f.version != pair.version:
        findings.append("configuration")
    if f.matches is not None and pair.control in f.matches:
        findings.append("control_matched")
    eligible = (
        f.job == "complete"
        and f.window is not None
        and f.dispatched is not None
        and f.indexed is not None
        and f.indexed < f.dispatched
        and "window" not in findings
    )
    if eligible and f.matches is not None and not positive:
        findings.append("rule")
    if positive and not f.received and not waiting:
        if f.action is False:
            findings.append("action_policy")
        elif f.action is True:
            findings.append("delivery" if f.receiver_up else "delivery_or_receiver")
        else:
            findings.append("action_or_delivery")
    if f.received and min(f.received) > pair.due + GRACE:
        findings.append("late_delivery")
    if len(f.received) > 1:
        findings.append("duplicate")
    if f.action is False and f.received:
        findings.append("action_conflict")
    if f.inconsistent:
        findings.append("correlation")
    if f.skew:
        findings.append("clock")
    if f.gaps:
        findings.append("telemetry")
    if (
        not findings
        and not waiting
        and not (
            eligible
            and f.version == pair.version
            and f.sid
            and positive
            and f.received
            and f.receiver_up
            and f.action is not False
        )
    ):
        findings.append("telemetry")
    if len(findings) > 1 or "clock" in findings or "telemetry" in findings:
        result = "unknown"
    elif findings:
        result = findings[0]
    else:
        result = "pending" if waiting else "shadow_pass"
    return {
        "result": result,
        "production": "unverified",
        "scope": {
            "tenant": "dispatch_lab",
            "source": "hec_accepted" if f.source is not None else "unconfirmed",
            "both_histories_indexed": f.indexed is not None,
            "eligible_job": eligible,
            "positive": {
                "in_job_results": positive if f.matches is not None else None,
                "correlated_receipts": len(f.received),
            },
            "near_miss": {
                "in_job_results": pair.control in f.matches if f.matches is not None else None,
                "delivery_expected": False,
            },
        },
        "last_confirmed": last,
        "findings": findings,
        "duplicates": max(0, len(f.received) - 1),
    }
