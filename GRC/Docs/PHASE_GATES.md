# Phase Gates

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