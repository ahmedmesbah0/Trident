# Local architecture and scope

The owner confirmed HatabaV2 as Blue and a separate GRC service. Blue baseline 6ff200e21d60122d60018422c0209d3d21194315. CNC419-p references use zero-based Word paragraph order including table cells in the integrated capstone handout. CSV evidence paths are targets only. Scope review remains open for policy hierarchy, AI inventory, UI and live dashboard tasks.

## GRC-0003
Use the TDR baseline for the local exchange pilot. Python 3.12 with FastAPI provides typed HTTP routes. PostgreSQL 16 with pgvector supports transactional receipt uniqueness and later retrieval. Keep GRC data separate from Blue. Original files will use a private volume with SHA-256 provenance. OCR deferred pending samples. No LLM calls or embeddings until provider, privacy and Arabic/English evaluation decisions. No ISO ingestion without access and no Egypt PDPL import until the edition is confirmed. Risk model, currency, human login and upload limits remain open.

## GRC-0004
Run independently in Compose. No EVE-NG dependency. No n8n in the request path. Blue exchange uses HTTPS, separate service tokens and flat v1 JSON. Preserve asset_id lookup as a single object under 500 ms. Blue sends incident_id plus revision with nullable timings and XAI. Red fixtures use Blue's provisional schema. Red confirmation, SARIF, single-step format and common envelope remain open. Do not treat fixture verification as independent proof. No active containment or PoC execution. Synthetic data only.

The exchange pilot tests compatibility before formal phase approval. It does not close G0 or certify the subsequent implementation gates.

## Decisions made while building, 2026-12-26

| Topic | Decision | Reason |
|---|---|---|
| ADR-002, ADR-003 | Changed on 2026-12-27, see below. Before: no LLM and no embeddings | The capstone handout names LLM and RAG for GRC and grades them |
| ADR-006 | Six risk methods as simplified project profiles. The register and optimizer always use the NIST style score | Past decisions stay comparable |
| ADR-007 | PDF, DOCX and UTF-8 text, 5 MB | Enough for circulars. No OCR |
| ADR-008 | Local logins with four roles | No identity provider was asked for |
| ADR-010 | Synthetic currency, objective is total residual risk reduction | No approved budget data |
| Schema changes | SQL at start-up, additive only. No Alembic | Small schema. This differs from GRC-0104 |
| Original files | Only the SHA-256 and the clauses are kept, not the uploaded file | Less data to protect. This differs from GRC-0303 |

## LLM and RAG in GRC, 2026-12-27

Decided by the project owner, because the capstone handout asks for "an LLM + Retrieval-Augmented Generation (RAG) architecture".

| Question | Decision |
|---|---|
| Which provider | OpenRouter, through a broker on blue-soc. GRC has no internet and no provider key |
| What may leave the lab | Text that the user marked as public or synthetic, control names, roles, tiers, response times. No host name, user, address or log text. An incident whose evidence includes the production firewall is refused |
| Embeddings | BAAI/bge-small-en-v1.5 on the GRC machine, vectors in pgvector |
| Which search | Clause against clause: BM25 and embeddings joined by rank. Questions of a person: embeddings first. Both measured with `lab/ct/grc-rag-eval.py` |
| What the model may do | Read, propose, draft. Code checks every citation, quote, number and dependency path. A person confirms |
| What it may not do | Change a score, coverage, an approval or an optimizer result |
| Without the broker | Rules, templates and search keep working |
