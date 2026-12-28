# TRIDENT | Rehearsal source

This directory contains the Blue and GRC services, the recorded Red report adapter, a sanitized input report and the peer fixtures used for technical review. The full coursework repository is [ahmedmesbah0/Trident](https://github.com/ahmedmesbah0/Trident), branch `blue/trident-local`. The working baseline was `da81028` with an additional receipt-correlation check in the full checkout. The included history is a local Git log extract. Confirm that the remote includes the submitted revision and that reviewers can open it. This package does not include a live offensive agent.

## Offline review

Use Python 3.14. From this directory in PowerShell, with no active lab credentials in the environment, run the following.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt -r grc/requirements.txt
.\.venv\Scripts\python.exe -m demo.exchange red --offline
.\.venv\Scripts\python.exe -m unittest discover -s grc/tests
.\.venv\Scripts\python.exe verify_fixture.py
```

The last check consumes the sibling Artifacts and Contracts directories. Extract the entire package before using it. The Red sample omits original request parameters and raw output. Retained digest identifiers refer to the original archive. Use the separately recorded integrity review in Red-trace.json. No keys are required for offline review.

## Proposed Compose setup

**Unexecuted definition.** The assessed Proxmox exercise used system services. The course asks for a booted Compose stack before the slot. A team operator must verify it in the permitted lab. Use a fresh directory, Python and Docker Compose v2 or later. Do not use a production environment file. The command below creates a new file and refuses to overwrite one.

```powershell
python -c "from pathlib import Path;import secrets;p=Path('.env.example');f=open('.env','x');f.writelines(v+'='+secrets.token_hex(32)+'\n' for v in [s.split('=')[0] for s in p.read_text().splitlines() if s]);f.close()"
docker compose -f compose.yaml config --quiet
docker compose -f compose.yaml up --build -d
docker compose -f compose.yaml ps -a
docker compose -f compose.yaml logs red delivery
```

The `blue` console uses fixture mode on http://127.0.0.1:18142/. The `grc` console uses the temporary database at http://127.0.0.1:18444/. Both use the analyst username. The GRC password is the local DEMO_ANALYST value. Derive the Blue password privately using the same function as the console. Never record the output in a video or commit it.

```powershell
python -c "import hmac,pathlib;s=dict(x.split('=',1) for x in pathlib.Path('.env').read_text().splitlines());print(hmac.digest(s['DEMO_SECRET'].encode(),b'analyst','sha256').hex()[:24])"
```

The Red replay job posts two findings. The Blue delivery job uses the Blue modules and a temporary in-memory outbox to post one paired incident. Both jobs should finish with exit 0. The standalone Blue console uses its own fixture store. Its state is independent of the exchange job. Check GRC receipts for two Red records and one Blue record. Database contents are temporary. Stopping the services discards this rehearsal state.

```powershell
docker compose -f compose.yaml down
```

The Compose network is internal. HTTP is for this synthetic isolated demonstration only. Server evidence used TLS. No n8n bus is used in this path. The applications and database run outside EVE-NG.

## Review map

- `blue/events.py`, `blue/findings.py`, `blue/incidents.py` normalize observations, check evidence and deliver incidents.
- `grc/app.py`, `grc/console.py`, `grc/domain.py` validate callers, store receipts, recompute risk and evaluate recovery.
- `demo/exchange.py` coordinates the fixture. `red/grc_adapter.py` converts the recorded finding.
- `tests/blue.json` contains the paired synthetic events and incident. `evaluation-*.json` contains detector measurements. `grc/samples` contains synthetic document examples.
- The sibling Contracts folder defines the GRC service profile. The in-repository contracts/openapi.json describes the original Blue peer interface. API-02 is metadata on events.
- Use `bash lab/ct/demo.sh` only in the full course checkout on the configured lab workstation. The privileged server launchers are intentionally outside this review subset.
