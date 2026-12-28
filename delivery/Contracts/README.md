# Exchange version 1.0

OpenAPI 3.0.3 describes the three HTTP paths and role requirements of the GRC exchange. The three JSON Schema files match the corresponding GRC service files. A synthetic SARIF 2.1.0 input is provided in ../Artifacts/paired.sarif. Its custom field requirements are enforced by grc/sarif.py and the finding schema. OpenAPI describes the outer envelope. Application checks also enforce time order, known assets and unique ordered steps.

| ID | Direction | Meaning |
|---|---|---|
| API-01 | Blue or Red to GRC | GET /api/v1/assets/profile with asset_id |
| API-02 | Exercise to Blue | X-Exercise-Run-ID and X-Attack-Stage stored outside model features |
| API-03 | Red to GRC | POST /api/v1/findings |
| API-04 | Blue to GRC | POST /api/v1/incidents |

Use lab TLS, separate service bearer tokens and ISO 8601 UTC timestamps. 201 creates a receipt, 200 acknowledges a repeat, 409 identifies a conflict and 422 rejects invalid input. 401 indicates a missing or disallowed identity. A human console account is separate from service credentials.
