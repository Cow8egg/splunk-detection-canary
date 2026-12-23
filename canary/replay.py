"""Deterministic fault injections. No network, production inference or timing claims."""

import json
import random
from collections import Counter
from dataclasses import replace
from typing import Any

from .model import GRACE, INGEST, VERSION, Facts, Pair, diagnose

SCENARIOS = (
    "nominal",
    "source",
    "ingestion",
    "late_arrival",
    "skipped",
    "partial",
    "window",
    "rule",
    "control_matched",
    "action_policy",
    "delivery",
    "receiver_down",
    "late_delivery",
    "duplicate",
    "configuration",
    "clock",
    "collector_gap",
    "loss_and_skip",
    "drift_and_duplicate",
)


def inject(pair: Pair, scenario: str, rng: random.Random) -> Facts:
    """Perturb independently generated handoffs, including two paired faults."""
    dispatch = pair.due + rng.randint(0, 6)
    arrived = dispatch + rng.randint(1, 10)
    baseline = Facts(
        source=pair.sent + 1,
        indexed=pair.sent + rng.randint(2, 30),
        ingest_checked=True,
        version=VERSION,
        job="complete",
        sid="scheduler_lab",
        dispatched=dispatch,
        window=(pair.due - 120, pair.due - 60),
        matches=(pair.positive,),
        action=True,
        received=[arrived],
        receiver_up=True,
    )
    no_delivery = replace(baseline, received=[])
    no_match = replace(no_delivery, matches=(), action=False)
    skipped = replace(
        no_match,
        job="skipped",
        matches=None,
        dispatched=None,
        window=None,
        sid=None,
        action=None,
    )
    duplicate = replace(baseline, received=[arrived, arrived + 3])
    return {
        "nominal": baseline,
        "source": replace(no_match, source=None, indexed=None),
        "ingestion": replace(no_match, indexed=None),
        "late_arrival": replace(no_match, indexed=dispatch + 2),
        "skipped": skipped,
        "partial": replace(skipped, job="partial", dispatched=dispatch),
        "window": replace(no_match, window=(pair.sent - 60, pair.sent)),
        "rule": no_match,
        "control_matched": replace(baseline, matches=(pair.positive, pair.control)),
        "action_policy": replace(no_delivery, action=False),
        "delivery": no_delivery,
        "receiver_down": replace(no_delivery, receiver_up=False),
        "late_delivery": replace(baseline, received=[pair.due + GRACE + 5]),
        "duplicate": duplicate,
        "configuration": replace(baseline, version="changed"),
        "clock": replace(baseline, skew=True),
        "collector_gap": replace(baseline, gaps=["index"], indexed=None, ingest_checked=False),
        "loss_and_skip": replace(skipped, indexed=None),
        "drift_and_duplicate": replace(duplicate, version="changed"),
    }[scenario]


def report() -> dict[str, Any]:
    """Score paired monitors against the same injected histories and deadlines."""
    rng = random.Random(37)
    matrix: dict[str, dict[str, int]] = {}
    false_pass = Counter(dict.fromkeys(["source_only", "indexed_pair", "full_path"], 0))
    isolated = []
    duplicates = unknown = 0
    repeats = 25
    for scenario in SCENARIOS:
        outcomes: Counter[str] = Counter()
        for _ in range(repeats):
            pair = Pair(600 + rng.randrange(60), "a" * 32, "b" * 32)
            f = inject(pair, scenario, rng)
            # One independent sweep after scheduler grace, with polling jitter.
            checked = pair.due + GRACE + rng.randint(5, 15)
            verdict = diagnose(pair, f, checked)
            result = verdict["result"]
            outcomes[result] += 1
            if scenario == "nominal":
                continue
            false_pass["source_only"] += int(f.source is not None)
            false_pass["indexed_pair"] += int(
                f.indexed is not None and f.indexed <= pair.sent + INGEST
            )
            false_pass["full_path"] += int(result == "shadow_pass")
            duplicates += verdict["duplicates"]
            if result == "unknown":
                unknown += 1
            elif result not in {"shadow_pass", "pending"}:
                isolated.append(checked - pair.sent)
        matrix[scenario] = dict(outcomes)
    isolated.sort()
    faults = (len(SCENARIOS) - 1) * repeats
    return {
        "experiment": "synthetic handoff replay",
        "nominal_pairs": repeats,
        "fault_pairs": faults,
        "false_healthy": dict(false_pass),
        "unknown_faults": unknown,
        "unknown_rate": round(unknown / faults, 4),
        "duplicate_alerts": duplicates,
        "modeled_seconds_to_single_finding": {
            "count": len(isolated),
            "p50": isolated[(len(isolated) - 1) // 2],
            "p95": isolated[(len(isolated) * 95 - 1) // 100],
        },
        "hec_body_bytes_per_pair": len(
            b"\n".join(
                json.dumps(e, separators=(",", ":")).encode()
                for e in Pair(1800000000, "a" * 32, "b" * 32).events()
            )
        ),
        "stage_matrix": matrix,
    }
