# Technical Design Requirements (TDR)

### 2. Technical Design Requirements (TDR)

### 2.1 Proposed stack (baseline, subject to ADR approval)

| Layer | Recommendation | Reason / boundary |
| --- | --- | --- |
| Backend API | Python 3.12 + FastAPI + Pydantic v2 | Matches proposal; typed REST/OpenAPI contracts; modular services. |
| Persistence | PostgreSQL 16 + pgvector; SQLAlchemy 2; Alembic | Relational audit/traceability plus vector retrieval in one reproducible database. |
| Document parsing | PyMuPDF for PDF; python-docx for DOCX; safe UTF-8 TXT parser | Page/paragraph-aware extraction. OCR is deferred behind an interface. |
| Embeddings | Provider abstraction; start with multilingual embedding model or approved API | Framework corpus may include English and Arabic; benchmark retrieval quality before lock-in. |
| LLM | Existing pre-trained model behind LLMProvider interface; one concrete provider selected in ADR | No model training. External calls receive synthetic/demo content only. |
| Optimization | OR-Tools CP-SAT or PuLP behind optimizer interface | Deterministic constrained optimization; compare to known optimum fixtures. |
| Testing | pytest, httpx TestClient, testcontainers or Compose test profile | Unit, integration, contract and end-to-end tests. |
| Packaging | Dockerfile + docker-compose.yml | All GRC services run reproducibly in Docker; no EVE-NG dependency. |
| Observability | Structured JSON logs, request IDs, health/readiness endpoints | Debugging and integration traceability. |
| Workflow automation | Optional n8n container after core approval flow works in backend | Only webhook routing, alerts and approval notifications. |

Do not add Redis, Kafka, Kubernetes, LangChain, graph databases or multiple LLM vendors unless a demonstrated requirement justifies them. Avoid technology sprawl in the first working release.

### 2.2 Logical architecture

API layer: authentication, authorization, request validation, versioned endpoints.

Application layer: use cases for document ingestion, requirement review, mapping, risk, treatment, BIA, approvals and integrations.

Domain layer: framework, requirement, control, evidence, mapping, asset, risk, treatment, BIA, incident and audit entities; deterministic rules live here.

AI/RAG layer: parser adapters, chunker, embedding provider, vector retrieval, LLM provider, structured-output validation, citation verifier and prompt-injection-resistant document handling.

Persistence layer: PostgreSQL relational tables and pgvector embeddings; immutable original-file storage in a local Docker volume for MVP.

Integration layer: Red/Blue API clients and inbound event handlers; versioned JSON schemas and idempotency.

Workflow layer: optional n8n, used only after backend approval endpoints and event semantics are stable.

### 2.3 Suggested repository layout

trident/
  docs/
    PRD.md
    TDR.md
    TECH_FLOW.md
    ADR/
    api/
    test-evidence/
  services/
    grc-api/
      app/
        api/v1/
        core/
        domain/
        schemas/
        services/
        repositories/
        integrations/
        ai/
        risk/
        optimizer/
        bia/
      migrations/
      tests/
      Dockerfile
  data/
    samples/
    synthetic/
    framework-seeds/
  contracts/
    common/
    grc-assets-profile/
    red-findings/
    blue-incidents/
  infra/
    docker-compose.yml
    postgres/
  scripts/
  .env.example
  .gitignore
  README.md

This is a proposed layout, not permission to overwrite an existing repository. Inspect and adapt the current tree first.

### 2.4 Data model — minimum entities

| Entity | Key fields / relationships |
| --- | --- |
| Framework | id, name, publisher, version, jurisdiction, source_uri, effective_date, license/access note, status |
| SourceDocument | id, framework_id nullable, version, filename, media_type, sha256, storage_key, parser_version, ingestion_status |
| DocumentChunk | id, document_version_id, page/section, text, offsets, embedding, content_hash |
| Requirement | id, framework_id, source_document_version_id, external_ref, title, text, source_location, review_status |
| Control | id, control_catalog_id, title, description, owner, implementation_status, policy_ref |
| Evidence | id, evidence_type, source_ref, source_location, sha256, collected_at, verified_by, verification_status |
| Mapping | id, source_requirement_id, target_requirement_or_control_id, relation_type, rationale, evidence_refs, confidence, status, reviewer |
| Gap / Conflict | id, involved_requirement_ids, type, explanation, evidence_refs, severity, review_status |
| Asset / Dependency | id, asset_key, name, type, owner, criticality_tier, ip_or_url, dependencies |
| Risk / RiskAssessment | id, asset_id, scenario, likelihood, impact, inherent_score, residual_score, method_id, formula_version, assumptions |
| Treatment / Safeguard | id, risk_id, strategy, safeguard_id, cost, expected_reduction, status, approval_id |
| Approval | id, subject_type, subject_id, approver_id, decision, rationale, timestamp |
| BIARecord | id, asset_id, MTD, RTO, WRT, RPO, units, recovery_strategy, validation_result |
| Finding / Incident | id, external_id, exercise_run_id, asset_id, source_system, payload_hash, received_at |
| AuditEvent | id, actor, action, entity_type, entity_id, before/after references, timestamp, correlation_id |

### 2.5 Critical data and integrity rules

Use UUIDs internally; preserve external IDs from Red/Blue without assuming they are globally unique. Store source_system + external_id as a unique pair.

All timestamps are timezone-aware UTC. Reject or normalize naive timestamps only under an explicit documented rule.

All cross-course payloads include schema_version, event_id, occurred_at, received_at, exercise_run_id where relevant, and idempotency key.

Use idempotency keys or a unique source_system/external_id constraint to prevent duplicate event application.

Store original document SHA-256, parser version, framework version and exact page/section citation.

AI-generated text is a proposal. It must not silently overwrite a human-approved requirement, mapping, risk score or approval.

Store raw input payload hash and a sanitized payload snapshot for audit; do not log secrets or unnecessary personal data.

Risk scores always store the methodology, formula version, input values, assumptions and calculation timestamp.

Use database constraints for valid enums, nonnegative money/time values, foreign keys and unique version identifiers.

Maintain append-only audit events for approvals, status changes, mapping decisions and risk recalculations.

### 2.6 Risk calculation design

MVP scoring profile: a transparent configurable 1–5 likelihood scale and 1–5 impact scale, with inherent score = likelihood × impact. This is a project-defined scoring profile inspired by risk-assessment practice; do not claim NIST SP 800-30 mandates this exact multiplication.

Residual risk must be recalculated from documented control effectiveness and the chosen methodology. A simple MVP formula may be residual = inherent × (1 − effectiveness_fraction), rounded only at presentation. The methodology adapter must expose the formula, scale mapping, assumptions, and version. A later methodology can replace the calculation without changing Risk API contracts.

Do not let the LLM calculate final risk scores. It may propose threat scenarios or explain analyst-provided inputs; deterministic backend code performs and records calculations.

### 2.7 Optimizer design

Model safeguard selection as a constrained optimization problem. Inputs: candidate safeguards, cost, estimated risk reduction per risk/scenario, dependencies/exclusions, budget cap and mandatory safeguards. Objective: maximize total modeled risk reduction (or another explicitly approved objective) while total cost <= budget. Store the assumptions and solver status. Include deterministic fixtures where the optimal combination is known. Do not describe an estimated risk reduction as guaranteed real-world ROI.

### 2.8 BIA design

Validate RTO + WRT <= MTD, with consistent units and nonnegative values. Validate RPO independently against the asset's maximum tolerable data-loss interval (for the MVP, compare RPO <= approved RPO limit). Never combine RPO into the RTO/MTD timeline. Recovery-site recommendations must use explicit cost, capability and recovery-time assumptions.

### 2.9 API contracts — version 1

| Direction / endpoint | Minimum contract | Rules |
| --- | --- | --- |
| GRC → Red/Blue: GET /api/v1/assets/profile | asset_id, ip_or_url, criticality_tier, mtd_minutes, rpo_minutes, applicable_standards | Authenticated service access; stable schema; UTC updated_at; pagination/filtering as needed. |
| Red → GRC: POST /api/v1/findings | finding_id, exercise_run_id, target_asset, cwe_id, stride_category, mitre_technique_id, cvss_vector, exploit_status, verified_poc; chain_steps for chained finding | Accept only verified status/evidence; idempotent; preserve chain; validate asset reference; do not execute PoC. |
| Blue → GRC: POST /api/v1/incidents | incident_id, exercise_run_id, target_asset, mitre_technique_id, mttd_sec, mttc_sec, mttr_sec, containment_action, residual_status | Idempotent; validate nonnegative metrics; preserve source; distinguish suggested vs executed containment. |

Common envelope (recommended): schema_version, event_id, source_system, occurred_at, received_at, correlation_id, idempotency_key, payload. Use OpenAPI plus JSON Schema checked into /contracts. Do not invent fields that peer teams have not agreed; version changes require a contract review.

### 2.10 Security controls

Authentication for human users and separate service credentials for Red/Blue; least-privilege scopes.

RBAC on write, approve, administer and read operations; approval separation-of-duties.

Upload allowlist for PDF/DOCX/TXT, size cap, MIME/signature validation, filename normalization, malware scanning hook and storage outside web root.

Treat uploaded documents and retrieved text as untrusted data; defend against prompt injection by never allowing document text to override system instructions or trigger tools.

Secrets only in environment/secrets manager; .env excluded from Git; provide .env.example with placeholders.

Rate limits and request size limits for upload and integration endpoints; safe error messages.

Audit all approvals and material decisions; protect audit records from ordinary update/delete paths.

External LLM payload minimization; synthetic data in demos; provider retention/data policy reviewed before use.

Dependency pinning, vulnerability scanning, container non-root user, health checks and minimal images.