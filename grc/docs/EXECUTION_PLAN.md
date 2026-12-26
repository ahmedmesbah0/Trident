# Phased Execution Plan and Numbered Task Backlog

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