# Task-by-task results

See the [three-team server rehearsal](rehearsal/README.md) for the recorded export and paired incident.

Evidence from the **live lab** (systemd services on the Proxmox CTs) is under
[`live/`](live/), one folder per task and UTC run ID. Each folder holds inputs,
expected outcome, actual records and timestamps. No peer has signed off; task
cards stay open where acceptance needs a witnessed or instructor check.

[SRS_COVERAGE](../docs/SRS_COVERAGE.md) is the index to read first: it maps every
requirement to the exact command and the live evidence folder that backs it.

The earlier fixture run (20261213T123938Z, standalone Docker) was removed in the
repo cleanup; the live runs under `live/` replace it. Synthetic data only; the
response recorder on fixtures was simulated, so no fixture test established real
protection or production detection quality.

## Commit names in captured output

On 2026-12-26 the history was rewritten to remove details of the production firewall, so later commits have new names. Captured files keep the name they were taken with.

| In the file | Now | File |
|---|---|---|
| 44d1b20 | f53a45d | [docker.txt](live/T-0012/20261226/docker.txt) |
| 86702f6 | 223a7f3 | [unit-tests.txt](live/T-0012/20261226/unit-tests.txt) |
