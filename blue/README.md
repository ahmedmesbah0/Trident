# blue/ — Blue Team SOC (CNC 411)

The detection, scoring, explanation and response engine. It runs as systemd
services on CT 4110 `blue-soc`. [SRS coverage](../docs/SRS_COVERAGE.md) maps each
requirement to the code and the live evidence.

## Flow

```
feeds ─▶ ingest ─▶ normalise ─▶ detect (rules + ML) ─▶ triage ─▶ brief ─▶ console
                                                          │
                                                          ▼
                                      approve ─▶ contain (drivers) ─▶ GRC receipt
```

## Files by job

**Collecting and normalising**
- `events.py`, `store.py` — the event record and its database.
- `agents.py`, `perimeter.py`, `perimeter_live.py` — pull Windows/Linux/firewall
  logs and turn each vendor format into one shape.
- `windows.py`, `linux.py` — per-platform parsers (Security/Sysmon, auditd).
- `ingest.py` — the TLS ingest endpoint collectors post to.
- `telemetry.py` — per-feed health, counts and freshness.

**Detecting and scoring**
- `rules.py`, `correlation.py`, `lab_detection.py` — the deterministic rules
  (DNS tunnel, spray, kerberoast, cron, sudoers, ARP, lateral movement).
- `baseline.py`, `evaluation.py` — the Isolation-Forest / nearest-neighbour model
  and the offline/held-out confusion matrix (`evaluate_lab.py` at the repo root).
- `lateral.py`, `directory.py` — the log-on graph and AD context.
- `triage.py`, `incidents.py`, `findings.py` — build cases from alerts.

**Explaining**
- `brief.py` — the XAI brief (features vs. baseline, ATT&CK, recommended action).
- `router.py` — the loopback broker to OpenRouter (counts only, citation gate).
- `grc_ai.py` — the GRC side of the same broker (five fixed tasks over HTTPS).
- `usage.py` — the shared daily token budget.

**Responding**
- `policy.py`, `containment.py`, `response_lab.py`, `lab.py` — the two-person
  approval, the safety gate and the disposable exercise target.
- `drivers.py`, `drivers_live.py` — the containment adapters (OPNsense, nftables,
  AD, FortiGate/Proxmox in code only). Only `OPNsenseBlock` runs live.
- `export.py` — hand findings/incidents to GRC over the exchange API.

**Serving the console**
- `web.py`, `console.py`, `overview.py`, `live.py`, `pipeline.py`, `profiles.py`,
  `rehearsal.py` — the FastAPI app, pages and the offline replay.
- `*.html` — server-rendered pages (`index`, `overview`, `admin`, `theme`).
- `attack.json` — the local ATT&CK text searched for briefs.
