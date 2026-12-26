# Live incident review and disposable containment

> This page describes the Docker build on a workstation. The live lab uses the same scoring, plus real containment on OPNsense. See [README](README.md) and [SRS coverage](Docs/SRS_COVERAGE.md).

## Run locally

Use the [installation steps](README.md) with Docker Desktop in Linux mode.
Run `docker compose up -d --build` after updating. Run `python setup_lab.py`
to display local credentials. Keep those credentials private.

Start `.venv\Scripts\python collect.py --interval 60` in PowerShell for
continuous collection. Ctrl+C stops the poller. It does not install a service.
The dashboard remains available after collection stops. [Telemetry](http://127.0.0.1:18041/telemetry)
refreshes each minute. Check both the upload indicator and event timestamp.
A duplicate upload can be recent even when its events are old.

## What creates an incident

Each accepted batch scores the affected feeds in UTC calendar minutes. The
service also scores retained history at startup. One incident key represents
one source and minute. Repeated submissions reuse the stored event fingerprints.
A stronger score or additional evidence at the same alert score can reopen
a reviewed incident with a higher revision. Review actions check the revision.
The local case ledger is separate from simulated incident delivery to GRC.

The model uses event counts, authentication failures, denials, code diversity,
process starts, registry and WMI activity, DNS entropy and session counts.
After 12 non-alerting minutes it compares the window with three nearest earlier
patterns from the same feed. Up to 120 earlier vectors are used. Fixed minimum
scales and the median limit the impact of sparse data. The strongest upward
difference and mean neighbor distance determine novelty. Signal rules remain
active during warm-up. The larger of rule and novelty scores triggers local
review at 0.80. This is a provisional threshold, not a calibrated probability.

The live view retains 500 observations and up to 240 compact baseline minutes
per source. Each incident preserves up to 12 sample observations separately.
Local incident and audit history persist in the database volume. Timed polling
can miss short bursts, events can span minute boundaries, and redaction prevents
reliable attribution to users or addresses. A source with few non-alerting
minutes may stay in warm-up. The earlier synthetic benchmark measures a
different model and cannot establish live accuracy.

## AI and privacy

Local explanations work without a key. For optional generation run
`.venv\Scripts\python configure_router.py` and enter the key in the hidden prompt.
Open a live incident, check the disclosure and choose **Request AI summary**.
The broker sends only aggregate event, authentication failure, traffic denial
and session counts with a fixed instruction. No live source name, identifiers,
timestamps, raw text or addresses are sent. The model provider receives the
counts. Review its suggestion against the evidence. The application checks
for an aggregate citation, never grants the model control of response actions
and falls back to the local explanation on errors. The fixture summary button
continues to use its original synthetic inputs.

## Response lab

[Response lab](http://127.0.0.1:18041/lab) is independent of the live inbox.
Sign in as approver in a separate browser profile. Every trial needs an explicit,
single-use approval. Refresh after two minutes if a ticket has expired.
The sole target is the dedicated endpoint on an internal Docker network.
The web service has no Docker socket or network administration privilege.
Only the exercise endpoint receives NET_ADMIN for its own network namespace.
Do not use the lab image with host networking. The sender and control containers
probe the endpoint service independently. Named volumes carry trial requests,
receipts and probe readings. No additional ports are published.

- **Block** drops the sender's inbound TCP service traffic. Control traffic and
  outbound probes should remain connected.
- **Isolate** drops non-loopback input and output in the endpoint. All four
  probe paths should fail during the trial.
- Both tests remove the dedicated nftables table after verification and check
  that all four connections recover. A missing receipt is unconfirmed.
  Inspect the lab before retrying. Recreating the disposable endpoint clears
  its private namespace. Neither operation affects Windows or Ubuntu WSL.

For a deliberate repeat of both real lab trials run
`.venv\Scripts\python verify_lab.py`. This also checks analyst denial and replay
rejection. Unit tests use temporary databases and mocked provider responses.
During the December 13 test, both containment actions passed before and after
recreation. The latest redacted sample added 15 observations and no alerts.
Windows Security denied access in the current session and Sysmon was unavailable.
Incident creation and late evidence were tested with controlled inputs.
Authenticated OpenRouter generation remains unverified without a configured key.
