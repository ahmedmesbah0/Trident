# T-0041 — Live Red Team run + Red→GRC hand-off (CT 4120 → GRC)

Captured 2026-12-27 (UTC) by [lab/ct/red-run.sh](../../../../lab/ct/red-run.sh) `--post`.
The agent ([red/main.py](../../../../red/main.py)) ran inside CT 4120 against the local
DVWA target `http://127.0.0.1:4280` (localhost-only), then the findings were converted
by [red/grc_adapter.py](../../../../red/grc_adapter.py) and POSTed to the live GRC
exchange. Captured output, not hand-edited; synthetic DVWA target, no production system.

## What ran

- `run.txt` — the agent's live step log. Steps 0–6 are the seeded probe chain (no LLM).
  Steps 7–9 are the **live planner** (Groq `openai/gpt-oss-120b`): it probed extra ports
  and then returned `done` on its own. Full pipeline end to end.
- `report.json` — the structured report (10 steps, 9 evidence items, 6 findings).
- `grc-post.txt` — the Red→GRC hand-off, captured twice:
  - first ingest of this run → **6× 201 Created**;
  - re-posting the **same** report → **6× 200** (idempotent duplicate).

## Findings

| ID      | Severity | Finding                              | Tool / step      |
|---------|----------|--------------------------------------|------------------|
| F-001   | low      | Missing security headers             | `http_get`       |
| F-002   | critical | DVWA default login                   | `nuclei`         |
| F-003   | critical | SQL injection on the `id` parameter  | `web_probe` sqli |
| F-004   | high     | Reflected XSS on the `name` parameter| `web_probe` xss  |
| F-005   | high     | CSRF on the password-change form     | `web_probe` csrf |
| F-006   | critical | OS command injection on the ping form| `web_probe` cmd  |

## Idempotency note

Each posted `finding_id` carries the exercise run id (e.g. `RUN-75DFF7D2BDF3-F-001`),
derived in `grc_adapter.build()` from the report's own content. So a **new** run never
collides with stored findings (always 201), while re-posting the **same** report is a
true duplicate (200). The GRC exchange keys receipts on `(source, finding_id, revision)`.
