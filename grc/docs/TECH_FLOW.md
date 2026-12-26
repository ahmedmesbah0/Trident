# Technical Flow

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