# Test Strategy and Required Test Matrix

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