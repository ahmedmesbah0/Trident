# T-0041 — Live Red Team run against DVWA (CT 4120)

Captured 2026-12-27 (UTC) by [lab/ct/red-run.sh](../../../../lab/ct/red-run.sh),
running [red/main.py](../../../../red/main.py) inside CT 4120 against the local
DVWA target at `http://127.0.0.1:4280` (localhost-only, not exposed off the host).

This is captured output, not hand-edited. The target is the intentionally
vulnerable synthetic DVWA app — no production system is touched.

## What ran

- `run.txt` — the agent's live step log (stdout).
- `report.json` — the structured report (7 steps, 7 evidence items, 6 findings).

## Findings (each backed by captured evidence)

| ID    | Severity | Finding                                   | Tool / step           |
|-------|----------|-------------------------------------------|-----------------------|
| F-001 | low      | Missing security headers                  | `http_get`            |
| F-002 | critical | DVWA default login                        | `nuclei`              |
| F-003 | critical | SQL injection on the `id` parameter       | `web_probe` sqli      |
| F-004 | high     | Reflected XSS on the `name` parameter     | `web_probe` xss       |
| F-005 | high     | CSRF on the password-change form          | `web_probe` csrf      |
| F-006 | critical | OS command injection on the ping form     | `web_probe` cmd       |

## Note on the planner step

Steps 0–6 are the seeded probe chain and run without any LLM call, so this
evidence reproduces offline. Step 7 is the first live planner call to the Groq
broker; in this capture it returned `401 Invalid API Key` because the demo key
was already rotated. Supply a valid `GROQ_API_KEY` to exercise the live planner
beyond the seeded chain — the seeded chain alone already demonstrates the full
executor → verifier → reporter pipeline end to end.
