# Open Decisions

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