# TRIDENT GRC local exchange

GRC runs independently. The optional overlay joins the existing HatabaV2 lab network. Only synthetic fixtures are configured. No Blue database credentials or lab data are copied.

## Windows PowerShell

Use Docker Desktop with Linux containers, Python 3, Git for Windows and the OpenSSL binary bundled with Git. Run from this folder.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File setup.ps1
docker compose -f compose.yaml -f compose.blue.yaml up -d --build --wait
curl.exe --cacert local/tls/grc.crt https://localhost:18443/health
powershell -NoProfile -ExecutionPolicy Bypass -File smoke.ps1
```

For standalone startup use 'docker compose up -d --build --wait' without the overlay or peer tests. Stop the connected project with 'docker compose -f compose.yaml -f compose.blue.yaml down' before removing the lab network. The named database volume persists. Keep .env and local/ private. setup.ps1 creates credentials and a 90-day self-signed development certificate. Verify the certificate using the local public CRT. Browsers may warn until they trust it.

## Exchange

Open https://localhost:18443/docs locally. The Docker endpoint on trident-lab_isolated is https://trident-grc-api:8443. Use Authorization Bearer with BLUE_TOKEN for incidents or RED_TOKEN for findings. Both can request GET /api/v1/assets/profile?asset_id=e856a781-183e-4b28-b473-3a83201a19eb. See contracts/ for flat JSON schemas. Receipt creation returns 201, replay 200, conflicts 409 and invalid data 422. Received evidence remains untrusted.

The tests require the sibling HatabaV2 checkout, trident-lab-blue-1 and trident-lab-blue:latest. The first test injects a client with explicit certificate trust into Blue's profile and outbox functions in a temporary process. The native check mounts the public certificate as the trust bundle only in a disposable Python 3.14 Blue test container because its HTTPX client disables environment trust. It uses a temporary SQLite outbox. Each complete smoke run adds three synthetic Blue receipts and one simulated Red receipt to GRC. No running Blue service is reconfigured.

Continuous lab forwarding is pending approved asset inventory, ASSET_MAP, certificate trust and delivery scheduling. Blue ingest and grc_delivery need GRC_URL and GRC_TOKEN (the Blue token only). Do not point the pilot at real data. The pilot uses a privileged PostgreSQL bootstrap account, startup DDL and static synthetic assets. Replace with scoped roles, migrations, request limits and audited asset management before deployment. SARIF, independent evidence review, risk updates and the remaining GRC workflows are pending.

## Console (CT 4114)

An analyst console is served at `/` on the same service: overview, risk register, BIA and recovery options, budget optimizer, approvals, incidents with after-action drafts, the Red/Blue exchange log, assets, framework status and an audit trail. Sign in with `analyst`, `riskowner`, `ciso` or `auditor`; the passwords are generated into `config.env` on the GRC CT (read them there, never commit them). Human logins cannot call `/api/v1`, and service tokens cannot open the console. Scores use the project-defined PROJECT-NIST800-30-LITE v1 method. Knowledge base (7 frameworks), regulation upload with page citations, cross-framework mappings with rationale, gap/drift analysis, conflict adjudication, traceability, policy hierarchy and the AI model registry are in `knowledge.py` and `compliance.py` (deterministic BM25 and rules, no LLM); SARIF 2.1.0 is accepted on `/api/v1/findings` (`sarif.py`). Live checks: `lab/ct/grc-m08m09.py`. Update the running CT with `lab/ct/grc-update.sh` (takes a snapshot first elsewhere, restores on failure) and prove it with `lab/ct/grc-e2e.py`. Evidence: `Docs/test-evidence/console.md`.
