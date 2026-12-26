# TRIDENT GRC

GRC keeps the asset list, receives Red findings and Blue incidents, recalculates risk, and records every human decision. It runs on CT 4114. [SRS coverage](../docs/SRS_COVERAGE.md) lists what works.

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

Install and check with `bash lab/ct/grc-deploy.sh` from the repo root, and test the LLM functions with `--ai`. Results: [live checks](docs/test-evidence/live-20261226.txt).

## Exchange

The API lives on CT 4114 behind TLS at `https://localhost:18443/` (open the tunnel with `lab/ct/open-soc.ps1`); `/docs` shows the live schema. Use Authorization Bearer with BLUE_TOKEN for incidents or RED_TOKEN for findings. Both can request `GET /api/v1/assets/profile?asset_id=...`. See [contracts/](../contracts) for the flat JSON schemas. Receipt creation returns 201, replay 200, conflicts 409 and invalid data 422. Received evidence stays untrusted.

Forwarding from the live lab is set up by `lab/ct/grc-link.sh`. Blue ingest and grc_delivery need GRC_URL and GRC_TOKEN (the Blue token only). The lab uses a privileged PostgreSQL bootstrap account, startup DDL and static synthetic assets. Replace with scoped roles, migrations, request limits and audited asset management before any real deployment.

> An earlier standalone Docker copy of GRC (compose + setup scripts) was removed; the systemd deployment under `lab/ct/` replaces it.

