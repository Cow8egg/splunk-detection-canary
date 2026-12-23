"""Check observable outage and recovery handoffs without depending on raw Splunk logs."""

import json
import sys
from pathlib import Path


def main(directory: Path, phase: str) -> None:
    """Require the designated result, eligible job, control exclusion and exact membership."""
    row = json.loads((directory / phase).read_text())
    facts = row["facts"]
    pair = row["expected"]
    expected = [pair["positive"]]
    if phase == "recovery":
        expected.append((directory / "peer").read_text().strip())
        outcome = "shadow_pass"
    else:
        outcome = "delivery_or_receiver"
    if (
        row["result"] != outcome
        or row["production"] != "unverified"
        or not row["scope"]["eligible_job"]
        or facts["source"] is None
        or facts["version"] != pair["version"]
        or not facts["action"]
        or facts["matches"] != sorted(expected)
        or facts["receiver_up"] != (phase == "recovery")
        or len(facts["received"]) != int(phase == "recovery")
    ):
        raise SystemExit(f"Unexpected {phase} evidence. Review the projected observations.")


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2])
