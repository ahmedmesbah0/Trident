# TRIDENT CNC 419 GRC — Markdown Execution Package

## Contents
- `PRD.md` — product requirements.
- `TDR.md` — technical design requirements.
- `TECH_FLOW.md` — system and data flows.
- `EXECUTION_PLAN.md` — phases and numbered backlog.
- `TASK_INDEX.md` — ordered task directory index.
- `tasks/GRC-XXXX.md` — one detailed Markdown file per task, including process and acceptance criteria.
- `PHASE_GATES.md`, `TEST_STRATEGY.md`, `DATA_SOURCES.md`, `STUDENT_SETUP.md`, `GITHUB_WORKFLOW.md`, `ASTRA_HANDOFF.md`, `OPEN_DECISIONS.md`, `RELEASE_CHECKLIST.md`, `REFERENCES.md`.
- `SOURCE_COMPLETE.md` — full sequential Markdown conversion of the original DOCX for traceability.

## Important
The task process files expand each original task statement into a repeatable implementation workflow. They do not authorize guessing missing project decisions or skipping the original Definition of Done. Resolve OPEN decisions explicitly and inspect the actual repository before changing it.

## AI boundary
Use an existing pre-trained LLM through a provider adapter. Do not build or train a foundation model. Custom work is the GRC backend, ingestion, retrieval/RAG, evidence validation, risk calculations, optimizer, BIA and governance.
