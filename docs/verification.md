# Verification and measurement

## Repeat the checks

Python 3.12 or newer, a POSIX shell and a disposable virtual environment are sufficient. Tests start short-lived HTTP servers only on loopback. Install the seven pinned development packages outside the checkout.

```sh
scratch=$(mktemp -d)
python3 -m venv "$scratch/venv"
. "$scratch/venv/bin/activate"
python3 -m pip install --require-hashes -r requirements-dev.txt
bash check.sh
deactivate
rm -rf -- "$scratch"
```

The check runs Ruff formatting, lint and documentation rules, strict mypy, test discovery, shell syntax and a byte-for-byte comparison with [the recorded JSON](../evidence/replay.json). GitHub Actions uses Python 3.12 and 3.15. GitLab expects a disposable Linux amd64 runner with Bash, Python, Docker, curl, tar and sha256sum. The image replay runs without a network or writable root. CI never obtains Splunk credentials or accepts a license.

To run release checks locally, use a full checkout, Gitleaks 8.30.1 and Trivy 0.77.0. Run `bash ci/audit.sh` and `bash ci/guard.sh`. The latter checks all reachable history, the index and local files. The dependency check explicitly verifies the package inventory. Review the infrastructure image and local image separately before deployment.

## Replay design

[The fixture generator](../canary/replay.py) fixes the random seed at 37. It creates 25 nominal pairs and 18 injected scenarios with 25 pairs each. In each group the send time varies across the minute, ingest delay spans 2–30 seconds before faults, dispatch jitter spans 0–6 seconds and delivery spans 1–10 seconds after dispatch. The same histories feed all three monitors.

- A source pass requires HEC acceptance. An indexed pass requires both histories by the 45-second ingest objective. A full pass requires the complete correlated observation including a quiet control.
- The matrix shows injected scenarios by verdict. The 25 nominal pairs all passed. Across the 450 faults, 350 yielded a single finding and 100 were unknown. The latter comprise clock conflict, lost observer telemetry and two paired-fault scenarios. Duplicate deliveries contributed 50 additional receipt rows.
- A modeled sweep occurs 5–15 seconds after the 40-second delivery grace. For the 350 single findings, nearest-rank p50 and p95 from scheduled emission to observation were 144 and 166 seconds. These follow the modeled schedule. No throughput or live latency conclusion follows.
- With a ten-digit event epoch the compact HEC body is 947 bytes for six events. Each mature observation normally adds two bounded searches, two metadata reads, one results read and three receiver reads. The scheduled job runs every minute even if no pair arrives. A missing scheduler action for a positive result adds one bounded lookup for a matching invocation. This count excludes TLS and HTTP overhead, Splunk replication, storage and internal indexing.

A production-only outage outside the shadow route is indistinguishable from normal operation. It is intentionally outside this replay denominator. A purpose-built scenario suite cannot establish a field false-negative rate.

## Mutation review

Each change was made separately in a temporary copy. The named test had to produce an assertion failure. A test import or invocation error did not count. The intact suite was then rerun.

| Area | Deliberate changes rejected | Count |
|---|---|---:|
| External ledger | Send before commit, omit send, remove window uniqueness, reverse backlog, ignore observer stall | 5 |
| Verdict | Ignore control, ignore missing positive, ignore manifest cardinality, make upper time bound inclusive, ignore duplicates, claim production health | 6 |
| Observer | Ignore SID, ignore manifest mismatch, accept finalized job, accept search warnings, ignore live drift, accept another invocation SID, misclassify a logged launch | 7 |
| Receiver and rule | Accept foreign app, lower threshold to two | 2 |

The first omission-of-send experiment exposed an assertion that ran only inside the send callback. The repaired test independently checks the call count and visibility from a second connection. All 20 mutations failed their targeted tests.

## Live regression

With the receiver stopped, Splunk Enterprise 10.9.0 completed a six-event search successfully and returned a positive match. Its scheduler record had a blank `alert_actions` field. The independent job-specific action log showed an invocation and the receiver had no receipt. Treating the blank field as a negative produced the wrong diagnosis.

The [regression test](../tests/test_observer.py) covers absent invocation evidence, unrelated jobs, another action, another component and the correct invocation. Missing evidence is inconclusive. The additional lookup only runs for a matching positive without scheduler confirmation. Delivery still requires an independent receipt.

## Alert-capable acceptance run

On 23 December 2026 a fresh Splunk Enterprise 10.9.0 trial ran the two scheduled windows in [the isolated lab](lab.md). Linux amd64 ran under Rosetta on Apple Silicon. Both windows passed strict TLS verification for HEC and REST, configuration checks, complete index checks and final job correlation. Each emitted pair contributed 947 bytes of event JSON before protocol overhead.

| Receiver | Events scanned | Job ms | Matching parcels | Action evidence | Receipts | Verdict |
|---|---:|---:|---:|---|---:|---|
| Offline | 6 | 185 | 1 | sendmodalert | 0 | delivery_or_receiver |
| Restored | 10 | 213 | 2 | scheduler | 1 | shadow_pass |

The failed window had an empty scheduler action field. A separate join of scheduler and invocation records confirmed one matching webhook launch. In recovery, one receipt contained the full manifest for the positive plus an unrelated parcel. The recorded difference between dispatch and arrival was 1 s at whole-second precision. Both windows excluded the near miss. No duplicate arrived before observation.

These two samples establish the observed failure and recovery in this lab. They cannot establish production availability, a latency percentile, or delivery to any real incident destination.
