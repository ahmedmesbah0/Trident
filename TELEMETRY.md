# Read-only collection and OpenRouter

> This page describes collection on a workstation. In the live lab FortiGate and OPNsense logs arrive through `lab/ct/syslog-collector.py`, LIN01 logs through `lab/ct/auth.py`, and OpenRouter summaries work. See [SRS coverage](Docs/SRS_COVERAGE.md).

The main inbox simulates decisions. [Live telemetry](http://127.0.0.1:18041/telemetry)
now opens [local incidents](LIVE.md) with optional counts-only AI summaries. No live observation authorizes a response. Use local analyst credentials from setup_lab.py. Run the following
from the project directory with Docker Desktop running.

## Collect on Windows and Ubuntu WSL

```powershell
docker compose up -d --build
.venv/Scripts/python collect.py --limit 30
.venv/Scripts/python collect.py --limit 100 --interval 60
```

The first collection command takes one sample. The second polls until Ctrl+C.
The collector reads accessible Windows Security, Defender, Firewall and Sysmon
channels plus authentication facilities 4 and 10 in Ubuntu-26.04. Linux message
text is classified in host memory and discarded. The service accepts only a
source category, UTC timestamp, numeric code, kind, DNS entropy and event
fingerprint. It keeps up to 500 observations per feed in local PostgreSQL.
Polling can miss bursts larger than the limit. Replaying a host event is idempotent.
The local test obtained 30 Defender, 30 Firewall and 30 Ubuntu records. Security
was denied and Sysmon was unavailable. No permissions were changed.

## Isolated perimeter feeds

For an approved lab only, run one listener per sender on a specific private
interface. Substitute the actual receiver and sender addresses in these examples.

```powershell
.venv/Scripts/python collect.py --vendor FortiGate --bind <lab-interface-IP> --sender <fortigate-IP> --port 5514
.venv/Scripts/python collect.py --vendor Cisco --bind <lab-interface-IP> --sender <asa-IP> --port 5515
```

These are UDP listeners for native FortiGate key-value and Cisco ASA syslog.
They start only on explicit invocation. No inbound ports or sender settings
were changed. UDP can lose packets and source filtering cannot authenticate
the sender. Use only on an isolated network. Each event uses receiver UTC.
No physical FortiGate or Cisco ASA was available for this test. WSL is the
only Linux environment exercised. External VM onboarding is pending.

## Assisted triage

```powershell
.venv/Scripts/python configure_router.py
```

Enter the key issued at [OpenRouter](https://openrouter.ai/settings/keys) at
the hidden prompt. It stays in the ignored .env file and is supplied to the
router container. Keep Docker and the project folder private. The default
OPENROUTER_MODEL is openrouter/free. The broker uses the
[chat completions API](https://openrouter.ai/docs/api/reference/overview).
From a fixture alert select **Summarize fixture**. The request contains
a technique, synthetic numeric features and numbered evidence references.
It excludes raw logs, usernames, addresses and internal identifiers. Successful
suggestions are cached per alert. The validator checks reference coverage and
token counts. It cannot verify factual accuracy. A missing key, service failure
or incomplete citations leaves the deterministic explanation in place.
The model catalog and missing-key path were verified. Authenticated inference
requires a key. Only mocked completions have been tested.

## Earlier synthetic detector comparison

Run .venv/Scripts/python evaluate_v2.py to reproduce [the metrics](evaluation-v2.json).
The new model combines Isolation Forest with distance to the nearest benign
training pattern after scaling by each feature's training range. A larger distance
increases novelty even beyond the forest's learned splits. The validation
false-positive budget remains 5%. Both versions selected 0.65.

| Synthetic set | Original ML recall | New ML recall | Original combined recall | New combined recall |
|---|---:|---:|---:|---:|
| Original test | 0/120 | 95/120 | 108/120 | 110/120 |
| Modified distribution | 0/120 | 31/120 | 0/120 | 31/120 |

All comparisons recorded zero false positives among 120 negatives per set.
The original test and drift examples were already known during development.
Repeated synthetic patterns can overstate generalization. Independent labeled
events are still needed. Live feeds now use a separate per-source nearest-neighbor model. Anomaly scores are not
probabilities. Historical fixture decisions retain their original explanation
and recorded score. The inbox also shows the current hybrid score.
