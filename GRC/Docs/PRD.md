# Product Requirements Document (PRD)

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