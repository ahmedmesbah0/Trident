# TRIDENT — Red Team pipeline handoff

## What this is
A six-part agent that plans one step at a time, is gated by a hard-coded
scope guard, executes only through a fixed tool set, and logs every step as
evidence with a hash. A verifier turns evidence into findings; the model
never gets to declare a vulnerability.

| file | role |
|---|---|
| contracts.py | shape of a step, evidence and finding |
| guard.py | allow / deny: hosts, ports, tools, forbidden patterns |
| executor.py | the only part that touches the target |
| planner.py | asks the model for exactly one step |
| verifier.py | fixed rules that decide what counts as a finding |
| reporter.py | writes report.json |
| main.py | the loop |
| export_grc.py | turns report.json into the GRC findings payload |

## Run it
```bash
export GROQ_API_KEY='...'        # never commit this
python3 main.py http://TARGET/
```
Optional: `TRIDENT_MODEL=<model id>` overrides config.json.
Target must be inside `allowed_hosts` / `allowed_ports` in config.json.

## Output
- `report.json` — engagement, target, every step with its guard decision,
  every piece of evidence, and the verified findings.
- `python3 export_grc.py report.json` — writes `grc_findings.json`.
- `python3 export_grc.py report.json http://GRC_HOST:PORT` — also POSTs it.

## Interface with the GRC platform
`POST /api/v1/findings` with:
`finding_id, exercise_run_id, target_asset, cwe_id, stride_category,
mitre_technique_id, cvss_vector, exploit_status`
Multi-step chains are one entry whose `chain.steps` list the actions in order.

## Interface with the Blue Team
The same `report.json`. Each finding carries `evidence_ref`, which points at
the evidence entry holding the exact request, the response hash and the time,
so detection can be correlated to a real event rather than a claim.

## The chain it demonstrates
One authenticated session, five steps:
1. login (token + session cookie)
2. SQL injection — confirmed by row count, not by an error string
3. reflected XSS — confirmed by a unique marker coming back unencoded
4. CSRF — the password form accepts a request with no anti-CSRF token
5. OS command injection — confirmed by `uid=` in the response

## Hard limits, by design
- The guard denies anything outside `allowed_hosts` / `allowed_ports`.
- `nuclei` is called with a fixed argument list; nothing from the model
  reaches a shell.
- A redirect off-scope is treated as a failure.
- `exploit_status` is `verified` only when the verifier's rule fired.

## Known constraints
- Groq free tier: 100 requests per model per day, 10 per minute. The planner
  spaces calls 7s apart and backs off on 429.
- The chain steps are seeded in the planner; the model plans what comes after.
