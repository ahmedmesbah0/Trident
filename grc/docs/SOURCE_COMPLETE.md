# TRIDENT CNC 419 GRC Execution Pack

TRIDENT

CNC 419 – GRC & Resilience Platform
Execution Pack

PRD • TDR • Technical Flow • Phased Task Backlog • Test Strategy • AI Handoff

Prepared for implementation handoff | 18 December 2026

### 0. Read This First — Implementation Contract

This document is the implementation baseline for the TRIDENT CNC 419 GRC subsystem. The authoritative course source is “The Integrated Cybersecurity Capstone: CNC 418, CNC 411, CNC 419” (uploaded handout), supplemented by the TRIDENT preliminary proposal, team contract, and the two later policy notes supplied in the conversation.

Build CNC 419 GRC as an independently runnable, testable service. Do not implement the Red Team or Blue Team systems inside this repository/module.

Design stable, versioned integration contracts for CNC 418 and CNC 411 from the beginning. Use mock payloads and contract tests until their real services are ready.

EVE-NG is only for CNC 411 network appliances and victim endpoints. GRC services, Red/Blue core services, applications and LLM targets run through Docker Compose.

n8n is OPTIONAL and may only orchestrate webhooks, notifications and human approval routing. It must not implement core GRC calculations, mappings, RAG decisions or BIA validation.

Use a pre-trained LLM through a provider adapter; do not train a foundation model. The custom engineering is ingestion, retrieval, mapping, evidence validation, risk engines, optimizer, BIA and governance.

Use synthetic or anonymized enterprise data only. Never send real proprietary records or unredacted personal data to external LLM APIs.

No phase is complete because code was generated. A phase is complete only when its acceptance criteria and tests pass and evidence is recorded.

Do not claim the plan guarantees zero defects. The plan reduces omissions through traceability, reviews, automated tests, security checks and explicit unresolved-decision tracking.

IMPORTANT: Do not create code, folders, migrations or endpoints before inspecting the existing repository and reporting its actual state. Do not overwrite existing work without a reviewed migration plan.

### 1. Product Requirements Document (PRD)

### 1.1 Product vision

Build a standard-neutral, AI-assisted Governance, Risk, Compliance and Resilience platform for a synthetic enterprise. It must ingest uploaded regulatory/standard documents, extract traceable requirements, map requirements across frameworks and organizational controls, identify gaps and potential conflicts, maintain an auditable risk register, recommend budget-constrained treatments, validate BIA/recovery constraints, and consume Red/Blue events through stable APIs.

### 1.2 Users and roles

| Role | Primary capabilities | Restrictions |
| --- | --- | --- |
| GRC Analyst | Upload documents; review extracted requirements; propose mappings; manage assets, risks and BIA records. | Cannot approve own material risk acceptance unless assigned that authority. |
| Risk Owner | Review assigned risks and treatments; provide rationale; approve/reject acceptance requests. | Only within assigned assets/risks and approval authority. |
| CISO / GRC Admin | Approve material risk acceptance/exceptions; manage framework versions, roles and governance settings. | All decisions must be audited. |
| Read-only Auditor | View approved records, evidence, mappings, risk history and audit trail. | No write access. |
| Integration Service | Submit validated Red findings and Blue incidents; retrieve asset profiles. | Machine identity, scoped permissions, idempotency required. |

### 1.3 In-scope capabilities (mandatory)

Framework/document ingestion: PDF, DOCX and TXT for MVP; validate file type/size, hash originals, extract text with page/paragraph provenance, version documents, and report parsing failures. OCR is a later extension unless required by an actual test document.

Requirement extraction: identify candidate requirements/obligations, preserve exact source excerpts and location, attach framework/version/section identifiers, and require analyst review before treating extracted requirements as authoritative.

RAG: chunk with source/page metadata, embed, retrieve relevant passages, and provide source citations in every generated mapping/explanation. No unsupported answer may be presented as evidence.

Cross-framework mapping engine: many-to-many mapping among requirements and organizational controls; relation types are equivalent, overlapping, partially overlapping and framework-specific. Include rationale, evidence, limitations, confidence as a triage signal only, reviewer status, and traceability.

Gap and conflict intelligence: identify incomplete coverage and possible incompatible obligations. Distinguish a true conflict from overlap, ambiguity, missing evidence or different scope. Escalate uncertain conflicts to a human reviewer.

Policy hierarchy: support policy, standard and procedure records with parent/child relationships, ownership, version, effective date and review status.

AI model governance: record model/provider/version, purpose, data categories, access boundaries, human oversight, evaluation status and model risks for AI used by the Red/Blue/GRC systems.

Asset and risk management: synthetic asset inventory, dependencies, criticality, threat scenarios, vulnerabilities/findings, inherent and residual risk, risk owner, treatment, review dates and risk history.

Pluggable risk methodologies: begin with one documented, configurable project scoring profile aligned with NIST SP 800-30 / ISO 27005 concepts; design adapters so additional methods can be added without rewriting domain logic.

Risk treatment: Mitigate, Transfer, Avoid and Accept. Acceptance and material exceptions require explicit authorized human approval and immutable audit history.

Budget-constrained optimizer: recommend safeguard combinations within a defined budget, expose cost/benefit assumptions and optimization status, and never silently auto-apply recommendations.

BIA and resilience: validate RTO + WRT <= MTD; validate RPO separately as a maximum tolerable data-loss interval. Compare cold, warm, hot, mirrored and shared recovery-site options using explicit input assumptions and cost/capability data.

Incident governance: ingest Blue incidents and Red verified findings; update risk context; generate reviewable breach-notification drafts, crisis escalation records and After-Action Reviews (AARs). These are drafts for human review, not legal conclusions.

Cross-course APIs: publish asset profiles; ingest Red findings and Blue incidents; preserve shared IDs, UTC timestamps, schema versions, provenance and idempotency.

Auditability: distinguish verified observations, AI suggestions, analyst-reviewed records and human-approved decisions.

### 1.4 Out of scope for this GRC implementation

Building or training a new foundation LLM.

Implementing Red Team scanning/exploitation or Blue Team telemetry detection/containment engines.

Running the GRC service inside EVE-NG.

Letting n8n replace custom backend business logic.

Making autonomous legal determinations or automatically declaring an organization compliant.

Using real enterprise confidential data or unredacted personal data in demos or external AI APIs.

Claiming formal certification or legal compliance from an AI-generated mapping.

### 1.5 Core acceptance outcomes

| ID | Outcome | Acceptance evidence |
| --- | --- | --- |
| PRD-01 | Upload an unseen regulatory document and extract candidate requirements. | Document version, SHA-256, extraction result, requirement list with exact page/section citations; analyst can correct/reject. |
| PRD-02 | Map requirements across frameworks and controls. | Many-to-many mappings with relation type, rationale, source citations, status and traceability. |
| PRD-03 | Find gaps and conflicts without false certainty. | Test fixtures cover overlap, partial overlap, true conflict, ambiguity and insufficient evidence; uncertain cases route to review. |
| PRD-04 | Maintain a configurable risk register. | Reproducible inherent/residual scores with methodology ID, formula version, inputs and audit events. |
| PRD-05 | Recommend treatments under a budget cap. | Optimizer output obeys budget, exposes assumptions and passes known-optimum test cases. |
| PRD-06 | Validate BIA recovery constraints. | RTO+WRT<=MTD and independent RPO validation; boundary and invalid cases tested. |
| PRD-07 | Exchange data with Red and Blue. | OpenAPI schemas, mock integration tests, idempotency and invalid-payload tests. |
| PRD-08 | Provide audit-ready evidence. | Every AI-assisted output has provenance; human approvals are attributed and timestamped. |

### 1.6 Non-functional requirements

Reproducibility: clean checkout + documented Docker Compose commands starts the GRC stack and migrations deterministically.

Reliability: database transactions, retries for transient outbound calls, idempotent inbound events, and clear failure states.

Security: authentication, role-based authorization, upload validation, secrets via environment variables, least privilege, safe error messages and dependency scanning.

Traceability: UTC timestamps, immutable UUID identifiers, source-document versioning, evidence provenance and audit events.

Explainability: distinguish model confidence from evidence-backed rationale; display exact citations and missing evidence.

Maintainability: modular domain services, typed schemas, migrations, API versioning, tests and architecture decision records.

Performance: establish measurable local baseline targets after sample corpus size and hardware are known; do not invent throughput claims before benchmarking.

Privacy: synthetic/anonymized test data only; redact secrets and personal data before external model calls.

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

### 3. Technical Flow

### 3.1 Document-to-mapping flow

1) User uploads a framework document → 2) API validates file and calculates SHA-256 → 3) original is stored in a controlled volume → 4) parser extracts text with page/section provenance → 5) chunker creates source-linked chunks → 6) embedding provider generates vectors → 7) chunks/vectors are stored → 8) LLM proposes candidate requirements and mappings using retrieved passages → 9) backend validates output schema and citations → 10) analyst reviews/edits/approves → 11) approved mapping and evidence enter the traceability graph and audit log.

### 3.2 Risk and treatment flow

Asset + threat scenario + vulnerability/finding + existing controls → methodology adapter calculates inherent risk → control evidence/effectiveness is reviewed → adapter calculates residual risk → risk owner selects or requests treatment → optimizer evaluates safeguard candidates under budget → analyst reviews recommendation → designated Risk Owner/CISO approves material acceptance or exception → audit event and risk history are committed.

### 3.3 Red/Blue integration flow

GRC publishes asset profiles. Red submits verified findings with exercise_run_id and chain context. Blue submits incident and containment metrics. GRC validates schema, authorization, timestamps, asset references and idempotency; stores source provenance; links findings/incidents to assets and risks; recalculates risk using deterministic rules; and produces a reviewable AAR. During early development, use mock JSON fixtures and contract tests; later switch base URLs to the peer services.

### 3.4 Failure flow

Malformed payload → reject with structured validation error and audit-safe metadata. Duplicate event → return idempotent acknowledgement without double-counting. Unknown asset → quarantine/reject into an integration error record for reconciliation, not silently create a new asset. Delayed/out-of-order event → preserve occurred_at and received_at, flag stale/out-of-order state and recompute under an explicit policy. LLM timeout/invalid JSON/no citations → mark AI task failed or needs-review; never fabricate a mapping. Database unavailable → fail closed for writes; do not claim success.

### 3.5 Mermaid overview for repository docs

flowchart TD
  U[Analyst / CISO] --> API[GRC FastAPI]
  API --> DOC[Document Ingestion]
  DOC --> PARSE[Parser + Provenance]
  PARSE --> VDB[(PostgreSQL + pgvector)]
  API --> RAG[RAG / LLM Provider Adapter]
  VDB --> RAG
  RAG --> REVIEW[Human Review]
  REVIEW --> MAP[Mapping & Evidence Engine]
  API --> RISK[Risk Methodology Engine]
  API --> OPT[Budget Optimizer]
  API --> BIA[BIA Validator]
  RED[Red Team] --> INT[Integration Contracts]
  BLUE[Blue Team] --> INT
  INT --> API
  MAP --> DB[(GRC Relational Records)]
  RISK --> DB
  OPT --> DB
  BIA --> DB
  API --> AUDIT[Append-only Audit Events]

### 4. Phased Execution Plan and Numbered Task Backlog

Execution is phase-gated, not calendar-week-based. Each task has an ID, deliverable, tests and exit condition. Astra must work one task at a time, report actual changed files, run the stated tests, and stop at phase gates.

### PHASE 0 — Repository reconnaissance and scope lock

No implementation until repository state and scope are known.

| Task ID | Implementation task | Definition of Done / Tests |
| --- | --- | --- |
| GRC-0001 | Inspect repository, git status, branches, current files, runtime and existing tests. Do not modify anything. | Report tree, detected stack, uncommitted changes, blockers and contradictions; no files changed. |
| GRC-0002 | Create requirements traceability matrix mapping each CNC 419 requirement to module, task, test and evidence. | Every mandatory Pillar I–IV, cross-course API and deliverable has a traceable row; unknowns marked OPEN. |
| GRC-0003 | Record Architecture Decision Records for language/framework, database, LLM provider, embeddings, storage and OCR scope. | No silent assumptions; provider choice may remain adapter-based until confirmed. |
| GRC-0004 | Confirm execution boundaries: Docker Compose for GRC; EVE-NG excluded; n8n optional orchestration only. | Compose scope and exclusions documented; no EVE-NG dependency. |

### PHASE 1 — Engineering foundation

Create a clean, runnable, testable GRC skeleton.

| Task ID | Implementation task | Definition of Done / Tests |
| --- | --- | --- |
| GRC-0101 | Create/adapt repository layout, Python environment, dependency lock and formatting/lint configuration. | Clean install succeeds; formatter/linter run; no unrelated modules created. |
| GRC-0102 | Create FastAPI app factory, versioned router, config validation and structured logging. | GET /health/live and /health/ready work; invalid config fails clearly; API smoke test passes. |
| GRC-0103 | Create PostgreSQL + pgvector Docker Compose service, persistent volume, health check and non-root API container. | docker compose up --build works from clean checkout; DB readiness is real, not fixed sleep. |
| GRC-0104 | Add SQLAlchemy models baseline, Alembic migrations and database session lifecycle. | Migrations apply/revert in test DB; app startup does not silently create schema. |
| GRC-0105 | Add pytest, unit/integration test profiles, CI workflow and coverage reporting. | CI runs lint, type checks, unit tests and migration smoke test. |
| GRC-0106 | Add .env.example, .gitignore, README setup and secret scanning rule. | No secrets committed; clean setup documented; .env.example contains no real keys. |

### PHASE 2 — Identity, audit and shared contracts

Establish secure actors, traceability and interoperability before business logic.

| Task ID | Implementation task | Definition of Done / Tests |
| --- | --- | --- |
| GRC-0201 | Implement user/service identity model and authentication adapter; start with secure local development auth if full SSO is not available. | Unauthenticated protected route denied; human and service identities distinct. |
| GRC-0202 | Implement RBAC permissions for Analyst, Risk Owner, CISO/Admin, Auditor and Red/Blue service roles. | Positive and negative permission tests for every role/action. |
| GRC-0203 | Implement append-only audit event service for create/update/review/approve/reject actions. | Before/after references, actor, UTC timestamp and correlation ID recorded; ordinary API cannot edit audit rows. |
| GRC-0204 | Define common IDs, UTC timestamp policy, schema_version, idempotency and error envelope. | JSON Schema tests validate valid and invalid fixtures. |
| GRC-0205 | Publish initial OpenAPI and JSON Schemas for asset profiles, Red findings and Blue incidents. | Contract files versioned; example payloads pass schema validation. |

### PHASE 3 — Framework catalog and document ingestion

Create reliable source data and document provenance before adding LLM behavior.

| Task ID | Implementation task | Definition of Done / Tests |
| --- | --- | --- |
| GRC-0301 | Implement framework/source-document/version entities and CRUD. | Framework versions are immutable; new version does not overwrite old version. |
| GRC-0302 | Implement secure upload validation for PDF/DOCX/TXT, size limit, MIME/signature checks, normalized names and SHA-256. | Reject spoofed extensions, unsupported formats, oversized and empty files. |
| GRC-0303 | Implement original-file storage adapter with local Docker volume for MVP. | Original file retrievable by authorized API; not publicly served; hash matches. |
| GRC-0304 | Implement PDF/DOCX/TXT parsers with page/paragraph provenance and parser version. | Fixtures preserve page/section locations; corrupted/scanned PDFs fail with explicit status. |
| GRC-0305 | Implement extraction job states, retry policy and error records. | Retry transient failures; deterministic parser failures become failed/needs-review; no false success. |
| GRC-0306 | Create initial seed import for lawfully accessible framework data and synthetic enterprise documents. | Seed is repeatable, source/license noted, and does not include pirated ISO text. |

### PHASE 4 — RAG and requirement extraction

AI proposes; backend validates; analyst approves.

| Task ID | Implementation task | Definition of Done / Tests |
| --- | --- | --- |
| GRC-0401 | Implement chunking strategy with source document version, page/section, offsets and content hash. | Every chunk resolves to exact source location; duplicate ingestion does not duplicate chunks. |
| GRC-0402 | Implement embedding provider interface and one selected multilingual embedding implementation. | Provider can be swapped; dimension/config validated; retrieval tests include English and Arabic samples. |
| GRC-0403 | Store/query vectors using pgvector with metadata filters by framework/version/document. | Top-k retrieval returns source-linked chunks; filters prevent cross-version leakage. |
| GRC-0404 | Implement LLM provider interface with timeout, retry, token budget and structured JSON output. | Mock provider tests deterministic; malformed output and timeout handled safely. |
| GRC-0405 | Implement requirement extraction prompt/schema and citation verification. | Each proposed requirement cites exact source excerpt/page; unsupported/uncited outputs rejected or marked needs-review. |
| GRC-0406 | Implement analyst review/edit/approve/reject workflow for extracted requirements. | Only reviewed/approved requirements are used as authoritative mapping inputs. |
| GRC-0407 | Implement prompt-injection and untrusted-document safeguards. | Adversarial document fixture cannot change system behavior, invoke tools or bypass authorization. |

### PHASE 5 — Cross-framework mapping, gaps and conflicts

This is a core graded engine, not a vector-similarity demo.

| Task ID | Implementation task | Definition of Done / Tests |
| --- | --- | --- |
| GRC-0501 | Implement requirement/control catalog and many-to-many relationship model. | One control can map to many requirements and one requirement to many controls. |
| GRC-0502 | Define mapping relation taxonomy: equivalent, overlapping, partially_overlapping, framework_specific. | Enum and semantics documented; invalid relationship rejected. |
| GRC-0503 | Implement candidate retrieval using semantic similarity plus metadata/structured filters. | Retrieval proposes candidates only; similarity score never equals compliance equivalence. |
| GRC-0504 | Implement LLM mapping proposal with rationale, limitations, evidence references and relation type. | Structured output validated; every rationale references source evidence from both sides. |
| GRC-0505 | Implement deterministic citation/evidence validator and mapping status lifecycle. | No mapping becomes approved without required evidence and human review. |
| GRC-0506 | Implement gap detection including partial coverage and missing evidence. | Fixtures distinguish uncovered, partially covered and evidence-missing cases. |
| GRC-0507 | Implement conflict candidate detection and human escalation. | Fixtures include genuine conflict, apparent conflict, overlap, ambiguity and insufficient evidence. |
| GRC-0508 | Build mapping evaluation set and calculate precision/recall/F1 by relation class. | Evaluation is reproducible and reports class-level errors; no invented benchmark claims. |

### PHASE 6 — Assets, threat model and risk engine

Deterministic risk math with pluggable methodology.

| Task ID | Implementation task | Definition of Done / Tests |
| --- | --- | --- |
| GRC-0601 | Implement synthetic enterprise assets, owners, criticality tiers and dependency relationships. | Asset IDs stable; dependency graph rejects cycles if cycles are disallowed by documented policy. |
| GRC-0602 | Implement threat scenario, vulnerability/finding and control-effectiveness records. | Source/provenance and status are explicit; AI suggestions remain separate from verified findings. |
| GRC-0603 | Implement methodology interface and documented MVP scoring profile. | Method ID/version, scales, formula, assumptions and units persisted. |
| GRC-0604 | Implement inherent risk calculation and boundary validation. | Known input/output unit tests; invalid scale values rejected. |
| GRC-0605 | Implement residual risk calculation from reviewed control effectiveness. | Effectiveness bounds validated; deterministic recalculation; no LLM final score. |
| GRC-0606 | Implement STRIDE classification assistance and SPOF/dependency analysis. | LLM may suggest; analyst review required; graph tests cover dependencies and SPOFs. |
| GRC-0607 | Implement Red finding ingestion hook to update risk context without trusting unverified claims. | Only schema-valid, authorized and correctly linked findings affect risk; duplicate events idempotent. |
| GRC-0608 | Implement Blue incident/containment ingestion hook and residual-risk recalculation policy. | Containment status and evidence validated; failed/unverified actions do not reduce risk. |

### PHASE 7 — Risk treatment and budget optimizer

Make optimization reproducible and auditable.

| Task ID | Implementation task | Definition of Done / Tests |
| --- | --- | --- |
| GRC-0701 | Implement treatment strategies Mitigate, Transfer, Avoid and Accept. | All four strategies available with required fields and validation. |
| GRC-0702 | Implement safeguard catalog with cost, applicability, dependencies and estimated risk reduction assumptions. | No missing cost/benefit assumptions; units/currency explicit. |
| GRC-0703 | Implement optimizer interface and deterministic budget-constrained solver. | Budget constraint never exceeded; solver status recorded. |
| GRC-0704 | Create known-optimum test fixtures, including dependencies and mutually exclusive safeguards. | Solver output matches expected optimum for small enumeratable cases. |
| GRC-0705 | Implement recommendation review and approval workflow. | Optimizer cannot auto-accept risks or apply safeguards; material acceptance requires authorized human approval. |
| GRC-0706 | Implement audit history for accepted/rejected optimizer recommendations and overrides. | Actor, rationale, timestamp and prior recommendation version preserved. |

### PHASE 8 — BIA, recovery and post-incident governance

Validate recovery mathematics and create reviewable governance outputs.

| Task ID | Implementation task | Definition of Done / Tests |
| --- | --- | --- |
| GRC-0801 | Implement BIA record with MTD, RTO, WRT, RPO and explicit units. | Nonnegative values and unit conversions tested. |
| GRC-0802 | Implement RTO + WRT <= MTD validator and boundary cases. | Equality passes; one-unit violation fails; RPO is not included in this equation. |
| GRC-0803 | Implement independent RPO bound validation. | RPO <= approved data-loss tolerance passes; violation fails independently. |
| GRC-0804 | Implement recovery strategy catalog: cold, warm, hot, mirrored and shared sites. | Recommendations based on explicit cost/capability/assumption inputs, not LLM-only choice. |
| GRC-0805 | Implement third-party SLA review checklist and issue flags. | Vague/unverifiable terms flagged as review items; no legal conclusion. |
| GRC-0806 | Implement crisis escalation and breach-notification draft records. | Drafts cite configured jurisdiction/source and require human legal/compliance review. |
| GRC-0807 | Implement AAR generator using incident timeline and verified metrics. | AAR links findings, alerts/incidents, containment and risk changes; AI claims cite inputs. |

### PHASE 9 — API integration and end-to-end workflows

Prove the GRC module works alone and exchanges data reliably.

| Task ID | Implementation task | Definition of Done / Tests |
| --- | --- | --- |
| GRC-0901 | Implement GET /api/v1/assets/profile with filtering/pagination and agreed fields. | Schema contract passes; access control and UTC timestamps tested. |
| GRC-0902 | Implement POST /api/v1/findings with validation, idempotency and chain preservation. | Valid Red fixtures accepted once; duplicate returns stable acknowledgement; invalid payload rejected. |
| GRC-0903 | Implement POST /api/v1/incidents with validation, idempotency and metrics checks. | Valid Blue fixtures accepted once; negative metrics and unknown assets handled safely. |
| GRC-0904 | Implement integration error/quarantine records and reconciliation endpoint or admin workflow. | Malformed/unknown/stale events visible; no silent data loss. |
| GRC-0905 | Implement end-to-end synthetic scenario from GRC asset → Red finding → Blue incident → GRC risk/AAR update. | One correlation ID and exercise_run_id trace the complete chain. |
| GRC-0906 | Add service-to-service authentication, retry/backoff and timeout policy. | Unauthorized peer denied; transient failure recoverable; no duplicate processing. |

### PHASE 10 — Security, reliability, evaluation and release

Only release after evidence-based gates.

| Task ID | Implementation task | Definition of Done / Tests |
| --- | --- | --- |
| GRC-1001 | Run full unit, integration, contract and end-to-end suite; fix all critical/high failures. | CI green; test report saved; known failures explicitly documented. |
| GRC-1002 | Run security checks: dependency scan, static checks, upload abuse tests, RBAC tests and container review. | No unresolved critical/high finding without documented mitigation and owner. |
| GRC-1003 | Run failure tests: DB outage, LLM timeout, malformed JSON, duplicate/out-of-order events and stale asset profile. | Safe failure behavior observed and documented. |
| GRC-1004 | Benchmark retrieval and mapping against labeled evaluation fixtures. | Precision/recall/F1 and limitations reported honestly. |
| GRC-1005 | Verify Docker Compose reproducibility from clean clone and empty volumes. | Setup guide works on a second machine/environment; migrations and seeds reproducible. |
| GRC-1006 | Produce report artifacts, API docs, architecture diagrams, screenshots and test evidence. | CNC 419 deliverable checklist complete; no fabricated results. |
| GRC-1007 | Conduct oral-defense review for every module and decision. | Each team member can explain model choice, prompts, context, limitations, math, interfaces and failure modes. |

### 5. Phase Gates — mandatory handover rules

| Gate | Must be true before next phase |
| --- | --- |
| G0 → G1 | Repository inspected; scope and requirements traceability matrix approved; no unresolved scope contradiction. |
| G1 → G2 | Compose starts from clean checkout; DB migrations, health checks, CI and baseline tests pass. |
| G2 → G3 | Auth/RBAC/audit and versioned schema contracts exist; unauthorized actions and duplicate IDs tested. |
| G3 → G4 | Document upload, hashing, versioning and provenance are reliable; parser failures explicit. |
| G4 → G5 | RAG retrieval returns exact source chunks; AI output schema and citation validator work; analyst review required. |
| G5 → G6 | Mapping relation taxonomy, gap/conflict fixtures and evaluation harness pass. |
| G6 → G7 | Risk formula and methodology version documented; calculations deterministic and reproducible. |
| G7 → G8 | Optimizer respects budget and matches known optimum; approval boundaries tested. |
| G8 → G9 | BIA equations and recovery assumptions validated; AAR output traceable to inputs. |
| G9 → G10 | Red/Blue contracts pass; duplicate, malformed, unknown-asset and out-of-order event cases handled. |
| Release | All mandatory CNC 419 acceptance criteria, security checks, reproducibility checks and deliverables have evidence. |

### 6. Data to download / prepare

Do not download everything blindly. Start with the open official sources below, record each source URL/version/license in a source manifest, and only then import it. ISO standards are copyrighted commercial publications; use university/library access or purchase. Do not use unofficial copies.

| Priority | Dataset / source | How to use it |
| --- | --- | --- |
| P0 | NIST SP 800-30 Rev. 1 — https://csrc.nist.gov/pubs/sp/800/30/r1/final | Risk assessment methodology reference; download official PDF from NIST page. |
| P0 | NIST SP 800-34 Rev. 1 — https://csrc.nist.gov/pubs/sp/800/34/r1/upd1/final | Contingency planning/BIA reference; use official BIA template linked from NIST page. |
| P0 | NIST CSF 2.0 — https://www.nist.gov/cyberframework | Use framework PDF, quick-start guides and official informative-reference mappings. |
| P0 | NIST SP 800-53 Rev. 5, Release 5.2.0 — https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final | Use official OSCAL JSON/XML/YAML control catalog where offered; record release 5.2.0. |
| P1 | GDPR Regulation (EU) 2016/679 — https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng/ | Official EUR-Lex legal text; retain article numbers and version metadata. |
| P1 | PCI DSS v4.0.1 — https://www.pcisecuritystandards.org/document_library/ | Download from PCI SSC Document Library; observe use terms. |
| P1 | ISO/IEC 27001:2022 — https://www.iso.org/standard/27001 | Obtain legally via university/library or purchase; do not redistribute copyrighted text. |
| P1 | ISO/IEC 42001:2023 — https://www.iso.org/standard/42001 | Obtain legally via university/library or purchase; do not redistribute copyrighted text. |
| P1 | Egypt PDPL Law 151/2020 | Obtain the authoritative Arabic/English text from an official Egyptian government/legal source or university library. Verify executive regulations and current status with instructor/legal source before treating obligations as definitive. |
| P0 | Synthetic enterprise dataset — created by team | Create fictional assets, policies, owners, budgets, risks, evidence, incidents and recovery values; never use real company records. |

### 6.1 Suggested synthetic seed package

| File | Contents | Minimum starting rows |
| --- | --- | --- |
| frameworks.json | Framework names, versions, publishers, source URLs and access/license notes. | 5–7 framework records |
| assets.json | Fictional enterprise assets, owners, criticality, MTD/RPO and dependencies. | 10–15 assets |
| controls.json | Team-authored controls plus legally usable NIST control seed data. | 30–50 controls |
| requirements.json | Selected, manually verified requirements with citations to source documents. | 20–30 requirements |
| evidence.json | Synthetic policy excerpts, configuration review records and test evidence. | 20–30 evidence items |
| risks.json | Synthetic threat scenarios, likelihood/impact, controls and treatment state. | 10–15 risks |
| safeguards.json | Candidate safeguards, costs, applicability and estimated risk reduction. | 10–20 safeguards |
| bia.json | Synthetic MTD/RTO/WRT/RPO and recovery-site options. | 5–10 BIA records |
| red_findings.json | Mock verified findings, including a multi-step chain example. | 3–5 events |
| blue_incidents.json | Mock incident/containment events and timing metrics. | 3–5 events |

The seed package is for engineering and evaluation, not a claim that the team has achieved compliance with those standards. Every imported source must carry publisher, edition/version, URL, retrieval date and license/access status.

### 6.2 Optional model resources

Embedding model: evaluate a multilingual embedding model such as BAAI/bge-m3 or intfloat/multilingual-e5-base if local embedding is required. Benchmark English and Arabic retrieval on your own labeled queries before selecting one.

LLM: select one approved hosted API or a local model after deciding whether local-only operation is mandatory. Keep the provider behind an interface. Use synthetic sample documents only with external APIs.

Do not train or fine-tune a model in the first release. Model fine-tuning is not needed to satisfy the stated GRC requirements.

### 7. Test Strategy and Required Test Matrix

| Test level | What it proves | Examples |
| --- | --- | --- |
| Unit | Pure business rules are correct. | Risk formulas, BIA inequalities, enum validation, optimizer constraints, timestamp normalization. |
| Integration | Components work together with real DB/parser/vector store. | Upload → parse → chunk → embed → retrieve; repository transactions; audit writes. |
| Contract | Peer services can exchange compatible data. | JSON Schema/OpenAPI valid/invalid fixtures for assets, findings and incidents. |
| End-to-end | User journeys work from API to persisted evidence. | Unseen document upload → requirements → mappings → human approval; Red/Blue event → risk update → AAR. |
| Security | Access and data boundaries are enforced. | RBAC matrix, upload spoofing/oversize, prompt injection, secrets scan, service auth. |
| Resilience | Failures do not corrupt records or create false approvals. | LLM timeout, DB outage, duplicate events, delayed events, malformed JSON, unknown asset. |
| Evaluation | AI-assisted functions have measured quality. | Requirement extraction precision/recall; mapping precision/recall/F1 by relation; citation correctness. |

### 7.1 Mandatory edge cases

PDF with no extractable text / scanned pages; corrupted PDF; password-protected document.

Same document uploaded twice; same framework with a new version; parser version changes.

Arabic and English passages; mixed-language retrieval; chunk split at page boundary.

LLM returns invalid JSON, fabricated citation, citation to wrong page, no evidence, contradictory suggestions or prompt injection.

Mapping relation is partially overlapping, framework-specific or genuinely conflicting; one-to-many and many-to-one mappings.

Risk input at minimum/maximum scale; missing impact; stale control effectiveness; unverified Red finding.

Optimizer budget exactly equal to cost, one unit below optimum, mandatory safeguards and mutually exclusive options.

BIA equality boundary (RTO+WRT=MTD), violation by one unit, RPO violation independent of RTO.

Duplicate Red finding / Blue incident; unknown asset; event out of order; wrong schema version; unauthorized service token.

Risk acceptance requested by unauthorized user; approver attempts self-approval where prohibited.

### 8. Download and setup checklist for the student

Install Git and a current Docker Desktop/Engine with Docker Compose plugin.

Install Python 3.12 only if running local tooling outside containers; application runtime remains containerized.

Create or obtain access to the team's private GitHub repository. Use feature branches and PR reviews.

Download the P0 NIST references and NIST OSCAL data; record exact version and source URL.

Obtain legal access to ISO/IEC 27001 and ISO/IEC 42001 through university library or purchase if required.

Obtain official PCI DSS and GDPR source files; ask instructor/university for authoritative Egypt PDPL source.

Prepare synthetic enterprise seed data using the file list above; do not upload real proprietary or personal data.

Choose LLM hosting mode (approved external API using synthetic data only, or local model). This decision is an ADR and must be settled before live RAG integration.

### 9. GitHub and collaboration rules

Use one shared private repository with clearly separated grc/, red/, blue/ and integration/contracts/ modules if the team uses a monorepo; GRC implementation stays independently runnable.

Use feature branches; every task ID maps to a GitHub Issue and branch/PR. Example branch: feature/GRC-0403-pgvector-retrieval.

Every PR includes task ID, summary, changed files, tests run, test output, risks and screenshots/logs where relevant.

Require at least one peer review and passing CI before merge.

Do not commit .env, API keys, real personal data, proprietary enterprise documents or unauthorized target information.

Keep ADRs for architecture changes and update the requirements traceability matrix when scope changes.

### 10. Astra Implementation Handoff Prompt (copy exactly)

You are the senior implementation engineer for TRIDENT CNC 419 GRC. Treat the attached Execution Pack and the uploaded official course handout as the source of truth. Implement ONLY the CNC 419 GRC subsystem in this phase. Do not implement Red Team or Blue Team internals.

NON-NEGOTIABLE RULES
1. Start with GRC-0001 repository reconnaissance. Do not write or modify code until you report the actual repository tree, git status, existing stack, current tests and any existing work.
2. Do not invent requirements, files, API fields, test results, data sources or completed functionality. Mark unknowns as OPEN and ask one concise blocking question only when necessary.
3. Work strictly one numbered task at a time in ascending task order. Before coding, restate that task's scope and acceptance criteria. After coding, list exact changed files and run the task's tests. Show actual command output or concise test summary. Stop if tests fail; do not proceed to the next task.
4. Do not overwrite or delete existing work without explaining the impact and obtaining approval.
5. Use Docker Compose for all GRC services. EVE-NG is not a GRC runtime. n8n is optional orchestration only and must never replace backend logic.
6. Use an existing pre-trained LLM through a provider interface; do not train a foundation model. AI outputs are proposals, not proof. Verify structured output and citations in backend code; risk math, optimizer and BIA validation must be deterministic backend logic.
7. Use synthetic/anonymized data only. Never send real proprietary records or unredacted personal data to external AI APIs.
8. Keep Red/Blue integration contracts versioned and stable. Use mock payloads until peer services are available. Preserve IDs, UTC timestamps, schema versions, provenance and idempotency.
9. Every phase must pass its gate before the next phase. Maintain docs/PRD.md, docs/TDR.md, docs/TECH_FLOW.md, docs/requirements-traceability.csv and docs/test-evidence/.
10. Security, auditability, reproducibility and oral defensibility are mandatory. Do not claim the system is compliant/certified or that a test passed without evidence.

FIRST RESPONSE REQUIRED
Return only:
A) repository reconnaissance findings,
B) contradictions or missing decisions,
C) proposed next exact task ID,
D) commands/tests you intend to run.
Do not start implementing until GRC-0001 findings are reviewed.

### 11. Open decisions — do not silently guess

| Decision ID | Question | Default / safe handling |
| --- | --- | --- |
| ADR-001 | Does the current repo already exist, and what stack/files are present? | Inspect first; adapt rather than regenerate. |
| ADR-002 | Is external cloud LLM API permitted, or must inference be local? | Keep provider interface; use deterministic mock in tests until decision. |
| ADR-003 | Which embedding model/provider and which languages must MVP support? | Benchmark English + Arabic sample queries before lock-in. |
| ADR-004 | What exact official Egypt PDPL source and executive regulation version will the instructor accept? | Keep source marked pending; do not invent legal text. |
| ADR-005 | Which licensed ISO editions can the team legally access? | Do not ingest unauthorized copies; use public NIST/PCI/GDPR sources meanwhile. |
| ADR-006 | Which risk methodology is required by instructor, if any? | MVP configurable NIST SP 800-30-style profile; document it as project-defined. |
| ADR-007 | What is the maximum upload size and allowed file types? | Set conservative configurable defaults; confirm before final API contract. |
| ADR-008 | Which auth method is expected for demo? | RBAC with local development auth first; external identity provider only if required. |
| ADR-009 | What is the shared Red/Blue API envelope and event lifecycle? | Propose common contract; obtain peer-team agreement before freezing. |
| ADR-010 | What is the approved budget currency and optimizer objective? | Use synthetic currency and explicit risk-reduction objective until agreed. |

### 12. Final release checklist

All four GRC pillars implemented and demonstrated.

Unseen regulatory document ingested; requirements extracted with citations; cross-framework mapping report includes rationale, gaps and at least one flagged conflict scenario.

Mapping supports many-to-many and all four relationship types.

Risk methodology is pluggable, versioned and reproducible; Red findings and Blue containment update risk context.

All four treatment strategies present; optimizer respects budget and has known-optimum test evidence.

BIA demonstrates RTO + WRT <= MTD and independent RPO validation.

Human approval for risk acceptance/material exceptions is enforced and audited.

Asset profile, Red finding and Blue incident APIs pass contract tests.

Duplicate, malformed, delayed, unknown-asset, stale-data and service-failure cases are handled visibly.

All GRC services run reproducibly using Docker Compose; clean setup instructions verified.

Report (8–10 pages), narrated demo video (3–5 minutes), GitHub repository, API documentation, architecture and test evidence are ready.

Every team member can explain model choice, prompt/context, evaluation, limitations, risk calculations, optimizer, BIA and integration interfaces.

### 13. Source documents and official references

| Reference | URL / note |
| --- | --- |
| Course handout | The Integrated Cybersecurity Capstone: CNC 418, CNC 411, CNC 419 (uploaded file; authoritative course scope). |
| TRIDENT proposal | TRIDENT_Preliminary_Project_Proposal.pdf (proposed architecture/stack and GRC scope; implementation choices remain proposals). |
| Team contract | TRIDENT_Team_Contract_section2.pdf (ownership, GitHub/PR, testing and team rules). |
| NIST SP 800-30 Rev. 1 | https://csrc.nist.gov/pubs/sp/800/30/r1/final |
| NIST SP 800-34 Rev. 1 | https://csrc.nist.gov/pubs/sp/800/34/r1/upd1/final |
| NIST SP 800-53 Rev. 5 | https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final |
| NIST CSF 2.0 | https://www.nist.gov/cyberframework |
| GDPR official text | https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng/ |
| PCI SSC Document Library | https://www.pcisecuritystandards.org/document_library/ |
| ISO/IEC 27001:2022 | https://www.iso.org/standard/27001 |
| ISO/IEC 42001:2023 | https://www.iso.org/standard/42001 |