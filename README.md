# Splunk Detection Canary

A parcel can appear in Splunk while the scheduled detection silently stops delivering alerts. This monitor follows a pair of harmless shipment histories from an external ledger through the scheduled job to a separate webhook receiver.

In a [live Enterprise trial](docs/verification.md#alert-capable-acceptance-run), stopping the receiver left the search green and the action field blank. The monitor traced the webhook invocation and isolated the failure to delivery or the receiver. After recovery it verified one receipt containing both expected matches and no near miss.

In a [deterministic replay](evidence/replay.json) of **450 faulty pairs**, indexing alone would have reported 325 healthy. The full check reported zero healthy and left 100 unresolved.

| Evidence required for a pass | False passes on injected faults |
|---|---:|
| HTTP Event Collector (HEC) accepted the batch | 425 |
| Both complete histories indexed on time | 325 |
| Rule, controls, job and receiver all agree | 0 |

These cases measure the response to known faults. Their frequency says nothing about incident rates. Every successful live verdict is scoped to the shadow tenant. **Production remains unverified.**

## Try it

From the repository root with Python 3.12 or newer, run the replay. It uses only the standard library, makes no connections and creates no ledger.

```sh
python3 -B -m canary demo
```

The JSON includes these counts and a scenario-by-scenario confusion matrix.

```json
{
  "false_healthy": {
    "source_only": 425,
    "indexed_pair": 325,
    "full_path": 0
  },
  "unknown_faults": 100
}
```

## How it works

```text
scheduler ── commit expectation ──► SQLite ledger ◄── independent watch
    │                                  ▲
    └── HEC ──► index ──► scheduled job │         observer
                               │       └────────────┤
                               └──► webhook ──► receipt service
                                                 + separate DB
```

The [saved search](splunk/dispatch_monitor/default/savedsearches.conf) groups ordinary shipment records by parcel and requires three distinct deferred attempts. A positive history has three deferrals. The near miss has two deferrals and an acceptance. The rule has no probe flag, special account or ID allowlist. The ledger alone knows the roles.

The default [Splunk webhook](https://help.splunk.com/en/splunk-enterprise/alert-and-respond/alerting-manual/10.2/configure-alert-actions/use-a-webhook-alert-action) includes the first result row. A successful POST could conceal other missing matches. The rule therefore emits one manifest with an independent count. The observer checks membership, cardinality, scheduler identity, job window, duplicate deliveries and the exact manifest received.

## Run and investigate

- [Disposable Splunk drill](docs/lab.md) stops the receiver before a scheduled job, then requires delivery of a fresh pair alongside an independent shipment. Requires authorized alert-capable Splunk Enterprise. Keep the vendor image isolated because its scan surfaced unresolved findings.
- [Operations](docs/operations.md) covers continuous scheduling, restart recovery, credentials, troubleshooting and cleanup.
- [Coverage](docs/coverage.md) explains what each probe actually exercises and how preferential treatment could hide production failures.
- [Verification](docs/verification.md) describes the replay, CI, deliberate mutations and measurement limits.

If a result is `unknown`, start with `last_confirmed` and inspect all `findings`. A missing source receipt leaves the emitter and response path in question. A missing scheduled job needs scheduler evidence before attributing the failure. Use a fresh pair to confirm recovery and keep the original failure in the ledger.

[MIT license](LICENSE). Splunk Enterprise is separately licensed.
