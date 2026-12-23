# Disposable alert delivery drill

This drill provisions a dedicated Splunk Enterprise instance. Run it only with authorization for the selected image, startup terms and alert-capable license. The script has no acceptance defaults. Consult [Splunk's container guide](https://splunk.github.io/docker-splunk/ADVANCED.html) for the applicable settings and provision `SPLUNK_GENERAL_TERMS` and `SPLUNK_START_ARGS` in the launcher environment. Supply no passwords there. No production service, page destination or host port is required.

Use a disposable Docker engine capable of Linux amd64 containers, Bash, Python 3.12+, tar and OpenSSL 3 or newer. Allow time for the image pull, two startup health checks and two scheduled search windows. Each boot gets at most 300 health polls spaced five seconds apart. Startup time never extends a probe deadline. On a constrained host, run the trial separately from other heavy builds. The [runner](../lab/run.sh) pins Splunk Enterprise 10.9.0 by digest and builds the Python tool from the checkout.

```sh
bash lab/run.sh
```

## Image boundary

The pinned vendor image scan surfaced unresolved package vulnerabilities, a bundled default key and key-like identifiers in bundled static assets. The identifiers have not been established as active credentials. A digest pins the image contents. The vendor findings remain open. Keep it confined to disposable test infrastructure with an internal Docker network, no published ports and no real data. The drill supplies a fresh CA and leaf certificate for management and HEC instead of trusting a vendor default. The Python tool image is built and reviewed separately.

## Acceptance gates

1. Create an internal network and distinct containers for Splunk, the external ledger and the private receiver. Generate a random admin password and index-restricted HEC token at runtime, plus a two-day local CA and server certificate. The disposable lab alone uses the initial administrative identity for observation.
2. Install the scoped search app, verified TLS for HEC and management, and an [exact webhook allowlist](https://help.splunk.com/en/splunk-enterprise/alert-and-respond/alerting-manual/9.2/manage-alert-and-alert-action-permissions/configure-webhook-allow-list). The isolated webhook hop is intentionally plain HTTP. It provides no production network assurance.
3. Require expected effective settings and a responsive receiver. Emit the pair and verify independent scheduler freshness. Stop the receiver before the eligible job runs. Require an indexed pair, eligible job, one positive, a quiet control, webhook evidence from the scheduler or an invocation for the exact job, and no reachable sink.
4. Restart the receiver. Emit a fresh pair plus an unrelated four-deferral parcel in a separate HEC request. Require the exact two-member manifest, one corresponding delivery, no control match and a scoped pass. The independent parcel is also synthetic.

Inspect only the projected observations. Do not share full container logs, environments or local configuration. A timeout, drift list or missing job must be resolved before claiming a live pass. Inspect the search owner, scheduler log visibility, webhook allowlist, service aliases and CA verification first. Release checks and CI use the offline replay and local HTTP fixtures independently of this licensed drill.

## Manual investigation

In an authorized, already configured shadow installation, use the [one-shot roles](operations.md) instead of provisioning another server. Run preflight, emit a pair, and wait for its check by ID. Stop only the dedicated test receiver in a separate window to reproduce a delivery failure. Restore it and check a new pair. Do not interrupt a shared service. The automatic drill verifies an additional controlled sender during recovery.

For an unreachable receiver, inspect the scheduled action before teardown. Substitute the nominal scheduled epoch and the narrow surrounding range in this search. It returns counts without exposing the SID or webhook payload.

```spl
index=_internal sourcetype=scheduler savedsearch_name=ParcelDeferrals app=dispatch_monitor earliest=<start> latest=<end>
| where scheduled_time=<epoch>
| join type=left sid [ search index=_internal source=*splunkd.log* component=sendmodalert webhook earliest=<start> latest=<end>
                      | stats count as action_log_rows by sid ]
| table scheduled_time status alert_actions action_log_rows
```

This optional query depends on local log fields and retention. Missing action logs leave invocation unresolved. Action selection or log counts alone do not prove a network request. The independently stored receipt is the delivery evidence.

## Cleanup

The exit trap removes generated containers, their anonymous volumes, network, temporary credentials and the local tool tag. Cached base images remain. An interrupted Docker daemon can leave resources behind. Identify this run's unique `dispatch-<hex>` prefix and remove only those resources on that engine. Rotate any credentials that escaped the disposable environment.
