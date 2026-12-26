# TRIDENT GRC

GRC keeps the asset list, receives Red findings and Blue incidents, recalculates risk, and records every human decision. It runs on CT 4114. [SRS coverage](../Docs/SRS_COVERAGE.md) lists what works.

| File | Holds |
|---|---|
| `app.py`, `sarif.py` | Exchange API for Red and Blue |
| `console.py`, `domain.py` | Logins, risk register, optimizer, approvals, audit log |
| `compliance.py`, `knowledge.py` | Standards, uploads, mappings, gaps, conflicts, policies, AI registry |
| `rag.py` | Search by words and by meaning, embeddings on this machine |
| `advisor.py`, `assist.py` | LLM drafts and suggestions, and the checks they must pass |
| `operations.py`, `resilience.py` | Risk methods, STRIDE and SPOF, SLA audit, breach clock, after-action review, trace |
| `ui.html` | The console |
| `samples/` | Synthetic regulation, SLA and test payloads |

Sign in as `analyst`, `riskowner`, `ciso` or `auditor`. Passwords are in `config.env` on CT 4114. Human logins cannot call `/api/v1`, and service tokens cannot open the console. An LLM reads clauses and writes drafts, all marked as AI. No score, coverage number or decision comes from it.

Install and check with `bash lab/ct/grc-deploy.sh` from the repo root, and test the LLM functions with `--ai`. Results: [live checks](Docs/test-evidence/live-20261226.txt).

# Local copy in Docker

The Docker copy has no embedding model and no AI broker, so it searches by words only and shows the rule results.

GRC runs independently. The optional overlay joins the existing HatabaV2 lab network. Only synthetic fixtures are configured. No Blue database credentials or lab data are copied.

## Windows PowerShell

Use Docker Desktop with Linux containers, Python 3, Git for Windows and the OpenSSL binary bundled with Git. Run from this folder.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File setup.ps1
docker compose -f compose.yaml -f compose.blue.yaml up -d --build --wait
curl.exe --cacert local/tls/grc.crt https://localhost:18443/health
powershell -NoProfile -ExecutionPolicy Bypass -File smoke.ps1
```

On Linux run `bash setup.sh` instead of `setup.ps1`, then the same Compose commands. `lab/docker-check.sh` in the repo root runs the peer tests there.

For standalone startup use 'docker compose up -d --build --wait' without the overlay or peer tests. Stop the connected project with 'docker compose -f compose.yaml -f compose.blue.yaml down' before removing the lab network. The named database volume persists. Keep .env and local/ private. setup.ps1 creates credentials and a 90-day self-signed development certificate. Verify the certificate using the local public CRT. Browsers may warn until they trust it.

## Exchange

Open https://localhost:18443/docs locally. The Docker endpoint on trident-lab_isolated is https://trident-grc-api:8443. Use Authorization Bearer with BLUE_TOKEN for incidents or RED_TOKEN for findings. Both can request GET /api/v1/assets/profile?asset_id=e856a781-183e-4b28-b473-3a83201a19eb. See contracts/ for flat JSON schemas. Receipt creation returns 201, replay 200, conflicts 409 and invalid data 422. Received evidence remains untrusted.

The tests require the sibling HatabaV2 checkout, trident-lab-blue-1 and trident-lab-blue:latest. The first test injects a client with explicit certificate trust into Blue's profile and outbox functions in a temporary process. The native check mounts the public certificate as the trust bundle only in a disposable Python 3.14 Blue test container because its HTTPX client disables environment trust. It uses a temporary SQLite outbox. Each complete smoke run adds three synthetic Blue receipts and one simulated Red receipt to GRC. No running Blue service is reconfigured.

Forwarding from the live lab is set up by `lab/ct/grc-link.sh`. Blue ingest and grc_delivery need GRC_URL and GRC_TOKEN (the Blue token only). Do not point the pilot at real data. The pilot uses a privileged PostgreSQL bootstrap account, startup DDL and static synthetic assets. Replace with scoped roles, migrations, request limits and audited asset management before deployment.

