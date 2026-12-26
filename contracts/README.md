# contracts/ — the exchange schemas

The JSON Schemas for the three-team exchange API. Both Blue and GRC validate
every request body against these, and `openapi.json` documents the endpoints.

| File | The object |
|---|---|
| `profile.json` | `GET /api/v1/assets/profile` response — an asset's tier, owner and dependencies. |
| `finding.json` | `POST /api/v1/findings` body — one Red finding (flat shape, or inside a SARIF 2.1.0 result). `red/grc_adapter.py` emits this. |
| `incident.json` | `POST /api/v1/incidents` body — one Blue incident with its timeline and revision. |
| `openapi.json` | The full OpenAPI 3.0 description of the exchange. |
| `*.invalid.json` | A deliberately-bad example of each, used by the tests to prove the validator rejects it (expects 422). |

Status codes: 201 new, 200 replay, 409 identity/payload conflict, 422 invalid.
Received evidence is always treated as untrusted.
