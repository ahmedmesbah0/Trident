## TRIDENT lab · T-0012 / NFR-2, NFR-7, M01-06

Linux on blue-soc during maintenance, from this checkout

```bash
sudo apt-get update
sudo apt-get install -y docker.io docker-compose-v2 python3-venv git
umask 077
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-local.txt
.venv/bin/python setup_lab.py
.venv/bin/python -m unittest discover -s tests -v
docker compose -f compose.lab.yaml up -d --build
```

Windows lab-mode commands are in [the workstation section](Docs/RUNBOOK.md). Keep setup output private. See [the execution runbook](Docs/RUNBOOK.md) for TLS ingest, provider selection and missing evidence. Use a separate Compose project for the historical fixture build below. Its smoke script expects seeded data and must never certify a lab deployment.

# TRIDENT Blue | CNC 411

**Live incident scoring and isolated Docker containment.** See [live operation, AI and response verification](LIVE.md). See [live collection, updated ML results and OpenRouter setup](TELEMETRY.md). Start with the [task results](evidence/README.md),
[9-page report](release/Blue.pdf) or [narrated demo](release/Blue.mp4).
The [drift study](evidence/T-0020/README.md) shows why automatic containment
remains disabled. This is a review build. Physical appliance and peer integrations are pending. The report and video describe the earlier fixture build.

## Start on Windows

Use Docker Desktop with Linux containers, Python 3.14 and PowerShell from this directory.

```powershell
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements-local.txt
.venv/Scripts/python setup_lab.py
docker compose up --build -d
.venv/Scripts/python smoke.py
.venv/Scripts/python -m unittest discover -s tests -v
```

Open [the console](http://127.0.0.1:18041/) with the analyst login printed
by setup. Run setup again to redisplay local credentials. Keep the output private.
Use a separate browser profile for the approver. Select LIN-01 or WIN-01
in Approvals, inspect the timeline and record one fixture decision.
Refresh after 65 seconds to see restored state and the next delivery revision.
NET-01 is held. The historical sample is already complete and remains separate.
The smoke script checks fixture-specific state and exports analyst HTML to local/.

```text
Analyst → 127.0.0.1:18041 → console → Blue ↔ PostgreSQL volume
                                      ↑
                     seeded events + mock Red and GRC records
```

Only the console publishes a Docker port. The response lab adds a private exercise network and three containers. A separate broker handles outbound OpenRouter requests. Its fixed upstream is Blue. Blue and storage
use the internal network. Do not expose HTTP Basic outside loopback. The generated
.env holds DB_PASSWORD, BLUE_SECRET and an optional OPENROUTER_API_KEY. Compose sets MODE=fixture and supplies
DATABASE_URL. The original fixture pipeline refuses other modes. Live scoring runs independently, and actual packet filtering is confined to the disposable endpoint. Unit tests use temporary SQLite.
For an offline CLI replay use .venv/Scripts/python -m blue.pipeline.
Stop with docker compose down. To reset **only after saving any needed evidence**,
docker compose down -v discards the project database. Start again to reseed.

## Contracts and roles

See [OpenAPI 3.0](contracts/openapi.json), [examples](tests/blue.json),
[design](DESIGN.md) and [lab boundaries](LAB.md). Use one object per request.
The fixture HTTP mock uses Basic authentication. The admin can inspect /admin
counts. Only the approver can post a decision with a valid form token.

| Exchange | Input and behavior |
|---|---|
| API-01 | grc GET /api/v1/assets/profile?asset_id=e856a781-183e-4b28-b473-3a83201a19eb |
| API-02 | Preserve X-Exercise-Run-ID and X-Attack-Stage in a separate tags table |
| API-03 | red POST /api/v1/findings with the finding object or one SARIF 2.1.0 result carrying it in properties |
| API-04 | grc POST /api/v1/incidents with the incident object and revision |

201 creates a record, 200 acknowledges a repeat, 409 flags an incident conflict,
422 rejects an invalid body. The fixture trusts only the supplied finding.
Identifiers are checked against the local fixture for correlation. Full peer
attestation, API authentication and schema extensions require joint review.

## Reproduction

- Run verify.ps1 to generate fresh per-task results and adapter timings.
- Run freeze.py to regenerate contracts. Install requirements-local.txt first.
- Run drift.py against the committed T-0013 baseline. It writes the optional comparison.
- For media builds install release/requirements.txt, create local/ and run
  release/speech.ps1 with Windows Zira followed by release/build.py.
  The PDF and video describe the recorded run. Review numbers before reuse.
- The [original board](plan/plans.md) defines the live release gates.
  The planning documents predate the code. Course originals and personal records are excluded.

Codex produced this prototype and synthetic evidence. Team verification, peer
review, personal attribution and instructor acceptance remain outstanding.
