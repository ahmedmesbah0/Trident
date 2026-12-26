# GRC console evidence (CT 4114, synthetic data only)

> Superseded by [live-20261226.txt](live-20261226.txt), 125 checks. This page records the first console release.

Commands and results from 2026-12-18/19. Nothing here uses real data. Seeded risks, safeguards and recovery strategies are synthetic assumptions.

## Unit tests (pure domain rules)
`python -m unittest tests.test_domain` in GRC/: 13 tests passed. Covers RTO+WRT<=MTD equality and one-unit violation, independent RPO, unit conversion, non-negative inputs, scale 1-5 rejection, effectiveness bounds, deterministic reproduction, project update policy, optimizer known optimum, budget boundary (equal and one below), dependency and mutual exclusion, role scoping, AAR content.

## Deployment checks (`lab/ct/grc-update.sh`, run on CT 4114)
50 checks passed: every role reads every page and API, anonymous and service-token access to the UI is denied, a human login is denied on /api/v1, a write without a CSRF token is denied, the auditor cannot decide, the exchange API still answers. Failure of any check restores the previous files automatically (exercised once: a SQL_ASCII database encoding broke start-up and the old version was restored).

## End-to-end scenario (`lab/ct/grc-e2e.py`)
22 steps passed. A verified two-step Red chain on lin01 raised likelihood 2 to 5 (residual 3.0 to 7.5). A contained Blue incident raised effectiveness 0.50 to 0.65 (residual 5.25). An AAR draft was produced from the Blue record. A replayed finding returned 200 and changed nothing. Acceptance by the Risk Owner was refused (403), the Analyst cannot decide, the CISO approved, a repeat decision returned 409, and the CISO could not approve their own request. The optimizer at budget 60000 chose S01,S02,S05,S06 for cost 59000 (residual 55.85 to 30.86). The Analyst could not approve their own recommendation. The audit chain verified and holds the approvals, recalculations and optimizer events.

## Native Blue exchange
`GRC/tests/native.py` run on blue-soc against CT 4114 over TLS: enrichment and delivery passed (201).

## Not covered
Document upload, RAG, mapping, gap and conflict detection (PRD-01 to 03), SSO, load testing and a dependency scan. The AAR is a factual draft, not an AI summary.
