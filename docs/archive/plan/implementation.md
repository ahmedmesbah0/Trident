# Blue implementation guide

[Board](plans.md) · [Acceptance tests](tests.md)

## Build one small service

Use Python, FastAPI, server-rendered HTML, PostgreSQL and Docker Compose. Keep one Blue codebase with separate modules. Use scikit-learn and a local model. A SIEM can forward events if already available. Begin with direct adapters. No CNN, LSTM, separate frontend or workflow service is necessary.

```text
Perimeter × 2 + Windows/AD + Linux → collectors → normalized events → rules + ML
                                                                        ↓
Peer tags and findings → correlation store ───────────────────────→ alert timeline
Asset profile → severity + safety policy ← analyst review ← cited incident brief
                           ↓
                  response driver → independent check → incident outbox → GRC
```

| Layer | Blue responsibility |
|---|---|
| Presentation | Inbox with severity and confidence, evidence timeline, approval panel, delivery status. |
| Business | Normalize, correlate, prioritize, decide, measure and export. |
| Safety | Backend permissions, lab scope, protected infrastructure, approval expiry, immutable decision history. |
| Intelligence | Window features, rules, anomaly scoring, explanations and retrieval over approved references. |
| Integration and storage | File and HTTP peers, log adapters, PostgreSQL tables, retry queue and evidence references. |

Use `MODE=fixture` by default. Read local peer records and use a recording driver. Integrated mode uses live HTTP and lab-only drivers with explicit authorization. Never bridge the lab to production. Stop and report scope violations. Use synthetic data, redacted logs and least privilege. Keep keys out of Git. Per policy.txt, optional self-hosted n8n may route approvals and alerts only. Commit workflow JSON and defend it orally. Implement core ML, XAI, retrieval and decisions in student backend code.

## Event to decision

1. Persist raw records once. Normalize to `event_id, timestamp_utc, received_utc, vendor, src_ip, dst_ip, host_id, user, process, mitre_hint, raw_log`. Use UTC ISO 8601 with Z. Preserve nulls for unavailable optional fields. Quarantine unparseable timestamps and missing source identity.
2. Use separate tables for exercise tags and scoring labels. Start with 60-second windows per host and source. Count failed authentications, distinct users, DNS entropy and unusual process frequency. Pass only numeric behavioral features to inference. Keep identifiers, raw text, ATT&CK hints, exercise tags and peer conclusions out of prediction.
3. Match known ordered signals with rules. Score unusual behavior with a benign-trained model. Compare rules alone, model alone and either triggering an alert. A model score alone cannot authorize action. Weight analyst urgency using asset tier after prediction.
4. Store alert ID, rule matches, observed values versus baseline, contributing features, event IDs, score, uncertainty and recommended action. Retrieve ATT&CK notes and the asset record for the analyst brief. Treat log text as data. Limit the local model to a proposed 2,000 input and 300 output tokens per brief. Record model and prompt version, latency and token usage. Use an evidence template if generation fails.
5. Apply the [decision table](tests.md). Require human approval for all high-impact actions including disabling accounts and isolating hosts. Protect gateways, domain controllers, SIEM, GRC and management routes. Record actor, time, target, approval, decision reason, state before and after, rollback and health check. Never treat a driver acknowledgement as proof of containment.
6. Keep incident, action, evidence and outbox records linked by UUID. Commit each incident revision and pending delivery together. Retry transient failures with backoff. Deduplicate on incident ID plus revision. Hold conflicting revisions for review.

## Blue boundaries to freeze at Gate 1

The [fixture](../../../tests/blue.json) groups example records for testing. Send records individually. Field extensions, query format, HTTP codes and retry semantics below are proposed conventions to agree with peers.

| Exchange | Blue behavior |
|---|---|
| API-01 · GET /api/v1/assets/profile?asset_id=… | Read asset_id, hostname, ip_or_url, criticality_tier, mtd_minutes, rpo_minutes and applicable_standards. Require tier 1–4 and measure the shared <500 ms target. Use a configurable freshness limit, initially five minutes. |
| API-02 · HTTP headers or syslog tags | Preserve X-Exercise-Run-ID and X-Attack-Stage for correlation and scoring only. Untagged activity still goes through detection. |
| API-03 · POST /api/v1/findings on Blue | Validate JSON or SARIF 2.1.0. Map SARIF results and properties into the fixture fields. Preserve ordered chain_steps, verified_poc references and provenance. Reject unverifiable evidence. Keep untrusted content inert. |
| API-04 · POST /api/v1/incidents to GRC | Send incident IDs, target_asset equal to asset_id, technique, UTC timeline, XAI evidence, response, status and KPI seconds. Include schema_version and revision. Retry only pending deliveries. |

Accept valid new records with 201, acknowledge identical repeats with 200, flag conflicting IDs with 409 and reject invalid schema with 422. Hold unknown references until resolved. Update missing timestamps with later revisions. Keep suggestions, verified observations and approved decisions visibly distinct.
