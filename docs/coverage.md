# Where the evidence stops

The bundled deployment is an isolated shadow tenant. **No production component is established as shared.** Its two probes exercise the deployed shadow search through real Splunk interfaces. The offline replay exercises only the diagnosis code. Neither establishes the reliability of another saved search.

## Per-probe evidence

| Handoff | Three deferrals | Two deferrals, then acceptance | Unverified production dependency |
|---|---|---|---|
| Origin | Generated locally, expectation committed before send | Same batch and timestamp, independent opaque ID | Business transaction, source logging, serialization at the application |
| Collection | HEC response with success code for the batch | Same response, no individual HEC acknowledgement | Forwarder, queues, network path and any other HEC token or routing policy |
| Storage | Observer checks all three events, multiplicity, event time and index time in `dispatch_lab` | Same checks for its three records | Other index, retention, workload, masking, routing and access rights |
| Search | Actual scheduled SID, eligible time window, final job status, exact SPL and result membership | Eligible at search time and absent from final results | Production scheduler pool, search owner, knowledge objects, dependencies and real traffic mix |
| Alert | Scheduler selection or a job-specific invocation, correlated arrival with matching SID and entire manifest | No action expected. Any result membership or receipt is a fault | Production suppression, escalation and incident-management integrations |
| Delivery | Delivery timestamp and duplicates at a separate test sink | No positive delivery evidence by design | Pager, downstream routing, human response |

A complete job with no control match establishes a bounded negative observation. It cannot prove which predicate rejected the control, that every indexed event was visible at dispatch, or that a later backfill will remain silent. The observer rechecks visibility after dispatch. It does not instrument the search pipeline internally.

## Guard against preferential handling

1. Keep synthetic roles outside event data. Fresh random IDs use the same schema and token. Both histories have identical field sets, input metadata and attempt counts. The only semantic difference is the third status.
2. Keep the detection independent of the observer. The saved search has no synthetic predicate, branch or bypass. Only an external observation search filters by the two IDs. The live configuration digest covers the predicate, cron, time bounds, scheduling, suppression, trigger settings, webhook destination and endpoint origins. The job must contain the reviewed SPL. A separate test pins the reviewed contract.
3. Exercise unrelated matching records in the same window. The recovery drill posts a four-deferral parcel separately and requires both matching IDs in the one delivered manifest. This catches first-row loss and filters admitting only exact three-attempt histories. It remains a controlled input.
4. Check for invisible differences outside the rule. A separate token, host, tenant, sourcetype, queue, role, time of day or fixed cadence can still receive preferential processing. A working synthetic HEC route can coexist with a broken production forwarder. These worlds produce the same observations here. The JSON always reports `production: unverified`.
5. Before claiming shared coverage elsewhere, compare the effective collection route, index-time transforms, field extractions, permissions, search SPL, dispatch settings, dependencies and action configuration with the intended production path. Record each shared resource identity and version independently. Compare ordinary, authorized delivery counts and latency at those handoffs. Revoke any shared-coverage conclusion on configuration change, unobservable routing, or disagreement. Never route probes to a real paging target.

The inspected settings are sampled during observation. A short-lived change restored before then may be invisible. A webhook receipt demonstrates arrival at this receiver, subject to the receiver trust boundary. It cannot certify TLS, authentication or delivery at a different endpoint.

## Action evidence

During a real receiver outage, Splunk Enterprise 10.9.0 returned a successful job with one result but an empty scheduler action field. The action log recorded an invocation for that same job. The observer now checks for an exact scheduled SID, action and component when the scheduler omits webhook selection. The projected evidence records the source as `scheduler` or `sendmodalert`. Neither establishes delivery. Absent selection, invocation and receipt, the live verdict stays ambiguous. The replay's `action_policy` case assumes explicit evidence of non-selection that an empty scheduler field cannot supply.
