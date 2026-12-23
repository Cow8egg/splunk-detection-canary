# Operating the shadow monitor

## Private deployment

Use a dedicated tenant containing only controlled shipment records. Install [dispatch_monitor](../splunk/dispatch_monitor) with a dedicated search owner, configure an exact allowlist on the search head and change the webhook URL to the private receiver's HTTPS origin plus `/alert`. The shipped destination, owner and ACLs are for the isolated [lab](lab.md). Review and adjust them before installation. Use an alert-capable deployment. [Splunk Free](https://help.splunk.com/en/data-management/splunk-enterprise-admin-manual/10.6/configure-splunk-licenses/about-splunk-free) does not demonstrate live alerts.

Run the receiver on loopback behind a trusted TLS terminator. Permit `POST /alert` only from the search head. Permit `GET /health` and `GET /receipt/<opaque-key>` only from the observer. Enforce source identity, a request rate limit, a 16 KiB body limit and a total timeout there. The bundled synchronous HTTP server is intended for small, isolated installations. It has no application authentication or TLS. Any writer with network access and a valid manifest could forge a receipt. Do not publish this port.

Use separate protected directories for the emitter and observer. Place the same `ca.crt` trust bundle and `endpoints.json` in both. The profile accepts three HTTPS origins with DNS names or IPv4 addresses and optional ports. Paths, credentials, query strings and insecure schemes are rejected.

```json
{
  "hec": "https://events.example.test:8088",
  "rest": "https://search.example.test:8089",
  "receiver": "https://receipts.example.test"
}
```

Without a profile, the fixed Docker aliases `splunk` and `receipt` select the isolated lab settings, including cleartext HTTP for receipts. Supply the profile outside the lab. Keep DNS, private files and the deployment image under change control.

| Role | Reads | Writes and outbound traffic |
|---|---|---|
| Emitter | `hec` file with a dedicated HEC token restricted to `dispatch_lab` | Inserts expectation in local ledger, sends one [HEC event batch](https://help.splunk.com/en/data-management/collect-http-event-data/use-hec-in-splunk-enterprise/format-events-for-http-event-collector), records acceptance |
| Observer | `login` file containing a separate HTTP Basic account and password joined by a colon | Searches the shadow index, scoped sendmodalert records and scheduler history, reads saved search, dispatched job, final results and receipt endpoints, appends snapshots |
| Watch | Local ledger, opened read-only | Reports freshness without contacting Splunk or the receiver |
| Receiver | Projected webhook payload | Writes separate receipt ledger before returning HTTP 200, no outbound calls |

Grant the observer only the search and job visibility needed for this app. Reading scheduler history may expose broader internal information. Isolate that permission and withhold edit, dispatch-management and administrative access. The observer never modifies the saved search. Supply only the credential for each role. Rotate files outside the checkout with owner-only permissions. Restrict directories to the service identities. Restart processes after CA or origin changes.

## Input and capacity limits

Each JSON event has a lowercase 32-character hexadecimal `parcel`, a positive integer `attempt` and a string `status`. Only `deferred` contributes to the rule. The test control ends in `accepted`. Events use `dispatch:json` in `dispatch_lab`. Both observer and rule project the raw event and timestamps before `spath` to avoid duplicate automatic JSON extraction. The manifest supports at most 100 unique matching IDs per minute. Foreign ID formats, duplicated IDs or cardinality disagreement invalidate delivery evidence. The observer caps search rows below 200, HTTP responses at 2 MB, and receipt lookups at 101 rows. Saturation requires investigation. It cannot certify delivery.

At one pair per minute, compact payloads total roughly 1.36 MB per day before protocol or indexing overhead. The sample index is capped at 100 MB with a nominal one-day retention setting. The SQLite ledgers have separate retention requirements.

## Start the roles

Python 3.12+ from the repository root. The following environment variables refer to paths, never credential values. Set `STATE` to an external local SQLite path shared by the emitter, observer and read-only watch on one machine. Use `RECEIPTS` on a separate machine and storage volume if possible. Avoid network filesystems. Run each long-lived process under its own supervisor.

```sh
python3 -B -m canary receive --db "$RECEIPTS"
python3 -B -m canary preflight --secrets "$OBSERVER"
python3 -B -m canary emit --db "$STATE" --secrets "$EMITTER" --continuous
python3 -B -m canary sweep --db "$STATE" --secrets "$OBSERVER" --continuous
python3 -B -m canary watch --db "$STATE" --max-age 150
```

Run `watch` independently every minute. A missing ledger, a stale expectation, negative age or an overdue unobserved window beyond the age allowance must trigger an external monitoring failure. Its zero status proves recent scheduling and observation progress only. A host failure can remove this signal entirely, so monitor the absence of the watch itself off-host.

- `emit` without `--continuous` schedules one pair. SQLite enforces one per UTC minute. A concurrent duplicate cannot send again. Missing response or interrupted execution leaves the recorded expectation unresolved. Never automatically resend that batch.
- `sweep` without `--continuous` observes up to five mature windows oldest first. It resumes after interruption without resending. Run one active sweeper. Concurrent observers can append redundant snapshots. Continuous roles start immediately then align to minute boundaries. A long request can skip a future tick. No missed schedule is fabricated after a restart.
- `check --db "$STATE" --secrets "$OBSERVER" --id "$POSITIVE" --wait` rechecks a specific pair, waiting through grace. Without an ID it selects the latest expectation, which may still be pending. Use `sweep` for backlog processing. An early observation never closes the post-grace obligation.
- `preflight` compares current saved search settings and reports differing keys only. It does not check the license, collection route, historical job or receiver. Re-run after configuration changes.

One-shot exit codes are 0 for successful operation, 1 for a finding, pending result or occupied slot, and 2 for invalid invocation or operational error. An empty sweep succeeds without certifying any window. A continuous process streams JSON verdicts and remains running across findings. Monitor stderr and process exits too. Ctrl-C exits with 130. The emitter does not retry ambiguous requests. Each HTTPS operation uses a 15-second socket timeout and a bounded response. Configure process-level limits separately.

## Interpreting a snapshot

The scheduled minute examines the half-open interval from two minutes before its nominal start to one minute before it. The observer checks actual job bounds, dispatch time and `_indextime`. A 45-second ingest objective leaves at least 15 seconds before scheduling. Delivery grace ends 40 seconds after the nominal run. Clock checks tolerate five seconds. Retained jobs have a 900-second TTL. Inspect failures promptly before artifacts expire.

| Finding | First investigation |
|---|---|
| `source` | Check the emitter, request response and ledger commit. An expectation alone proves intent. |
| `ingestion`, `event_shape` | Verify HEC acceptance, token index restriction, extraction, counts and search visibility. HEC acceptance is no index acknowledgement. |
| `late_arrival`, `window` | Compare index times to actual dispatch and bounds. Check later backfills independently. |
| `execution` | Check scheduler skips and job failures, warnings or early finalization. |
| `rule`, `control_matched` | Compare field extraction, predicate and final result membership. A near miss must stay quiet. |
| `configuration`, `correlation` | Review drift, actual job SPL, result count, SID and manifest before trusting a POST. |
| `action_policy`, `action_or_delivery` | Examine suppression, action selection, webhook allowlist and action logs. Absent action telemetry cannot locate delivery failure. |
| `delivery`, `delivery_or_receiver` | The scheduler listed the action or a matching invocation was found. Verify launch, network route, sink health and durable writes. Selection alone cannot prove an outbound request. |
| `duplicate`, `late_delivery` | Review receipt times, retries and overlapping dispatch. Only deliveries visible at observation time count. |
| `unknown` | Inspect each finding and evidence gap. Check clock synchronization, simultaneous faults, job expiry and collector permissions. |
| `shadow_pass` | See the [per-probe limits](coverage.md). Keep production monitoring independent. |

The ledger holds opaque IDs, timestamps, policy and endpoint digests, counts, timing and verdicts. The receiver stores hashed job identifiers, opaque members and arrival times. Neither stores webhook bodies, raw events or credentials. Both ledgers grow until rotated. Monitor free space. Retain prior snapshots for investigations. Stop writers before archiving or deleting the two external SQLite files and their sidecars. Remove disposable credential directories and revoke access separately.
