# Local exchange results

Windows Docker Desktop, HatabaV2 6ff200e21d60122d60018422c0209d3d21194315. Command: powershell -NoProfile -ExecutionPolicy Bypass -File smoke.ps1

- 12/12 synthetic profiles matched Blue, max 8.746 ms in this run.
- Unauthenticated lookup and wrong service denied. Invalid body, unknown asset and timing inconsistencies rejected.
- Blue outbox delivered. Replay returned 200. Conflict and stale revision returned 409.
- Native Blue enrich and grc_delivery succeeded, 201 on first try in an isolated check container.
- Simulated Red JSON accepted. Reversed chain and unverified findings rejected. Replay and conflict checks passed.
- Database after repeated tests contained six Blue receipts and one simulated Red receipt. Health returned ready.

No live telemetry, Red service, sustained load, SARIF or full exercise tested.
