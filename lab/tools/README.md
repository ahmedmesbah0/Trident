# lab/tools/ — standalone host helpers

Small scripts run by hand on a lab host, separate from the collectors and the
deployment scripts.

| File | What it does |
|---|---|
| `measure.ps1`, `measure.sh` | Measure endpoint overhead for a fixed workload (`before`/`after`), on Windows and Linux. Used for NFR-8. |
| `verify.ps1` | Regenerate fresh per-task results and adapter timings for the evidence folders. |

The Windows event collector helper `read_events.ps1` lives at the repo root, next
to `collect.py`, because the collector loads it by name.
