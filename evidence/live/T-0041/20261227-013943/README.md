# T-0041 — Live Red Team run against DVWA (CT 4120)

Captured 2026-12-27 (UTC) by [lab/ct/red-run.sh](../../../../lab/ct/red-run.sh),
running [red/main.py](../../../../red/main.py) inside CT 4120 against the local
DVWA target at `http://127.0.0.1:4280` (localhost-only, not exposed off the host).

This is captured output, not hand-edited. The target is the intentionally
vulnerable synthetic DVWA app — no production system is touched.

## What ran

- `run.txt` — the agent's live step log (stdout).
- `report.json` — the structured report (10 steps, 9 evidence items, 6 findings).
- `grc-post.txt` — the live Red → GRC hand-off: all 6 findings POSTed to the GRC
  exchange (201 Created), and a re-post rejected as 409 Conflict (idempotent on
  `finding_id`). This closes the integration loop between the three teams.

Steps 0–6 are the seeded probe chain and run with no LLM call. Steps 7–9 are the
**live planner** (Groq `openai/gpt-oss-120b`): it chose to probe `/admin` and
`/login` (both 404, no finding) and then returned `done` on its own once the chain
was exhausted. So this capture exercises the full pipeline end to end —
planner → guard → executor → verifier → reporter — including the live AI planner.

## Findings (each backed by captured evidence)

| ID    | Severity | Finding                                   | Tool / step           |
|-------|----------|-------------------------------------------|-----------------------|
| F-001 | low      | Missing security headers                  | `http_get`            |
| F-002 | critical | DVWA default login                        | `nuclei`              |
| F-003 | critical | SQL injection on the `id` parameter       | `web_probe` sqli      |
| F-004 | high     | Reflected XSS on the `name` parameter     | `web_probe` xss       |
| F-005 | high     | CSRF on the password-change form          | `web_probe` csrf      |
| F-006 | critical | OS command injection on the ping form     | `web_probe` cmd       |
