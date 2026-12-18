# SRS coverage — Blue Team + GRC (verified 2026-12-18)

Scope: only the Blue (CNC 411) and GRC (CNC 419) parts of `Requirments_Docs/CNC_418_411_419_Enterprise_SRS.docx`.
Status words: **PASS** = verified live in the lab CTs; **OFFLINE** = verified by unit tests/fixtures only; **PARTIAL**; **NOT MET** = not built or needs hardware/keys we do not have. Nothing here is marked done without evidence.

Live evidence: `lab/ct/grc-probes.py` (21 PASS, ran in CT 4114), `lab/ct/grc-e2e.py` (22 PASS), `lab/ct/grc-update.sh` (50 PASS), unit tests (49 Blue + 13 GRC), screenshots in `evidence/screens/` (`lab/ct/screenshots.py`).

## Blue ↔ GRC integration
| Check | Result | Evidence |
|---|---|---|
| Blue enriches events with GRC asset profile over TLS (GRC_CA) | PASS | LIN01 `su` event carries host_id/tier, stale=False |
| Blue delivers incident/KPI receipts to GRC (outbox timer) | PASS | `tests/native.py` → 201; receipts BLUE visible in GRC |
| GRC down → Blue still ingests (fail-open, profile stale) | PASS | GRC stopped, 5 telemetry POSTs on blue-soc returned 201, GRC restarted |
| Blue token cannot post findings, Red token cannot post incidents | PASS | probes |
| Incident → risk likelihood ≥4 and containment raises control effectiveness | PASS | e2e |

## GRC
| ID | Status | Notes |
|---|---|---|
| M01-01/02 asset profile API, token identity, p95 < 500 ms | PASS | p95 17.8 ms over 100 calls |
| M01-04 findings intake | PARTIAL | custom JSON schema works; **SARIF 2.1.0 not supported** (rejected 422) |
| M01-05 incident intake, idempotency (E08) | PASS | dup 200, conflict 409, stale revision / bad timeline / bad MTTD 422 |
| M01-06 | PARTIAL | |
| M10-01 risk methodology | PARTIAL | one methodology (NIST 800-30-lite) |
| M10-03/04 residual risk + deterministic recompute from receipts | PASS | e2e |
| M11-01/02/03 BIA RTO/WRT/MTD/RPO + optimizer | PASS | e2e: budget 60000 → S01,S02,S05,S06, 55.85→30.86 |
| M12-01 AAR draft | PASS | facts only |
| M12-02 SLA auditor | NOT MET | |
| M12-03 breach clock | NOT MET | |
| M12-04 AAR | PARTIAL | draft only |
| M08-01..03 document upload / RAG / mapping / conflicts | NOT MET | blocked on ADR decisions |
| M08-04 asset inventory | PARTIAL | static `assets.json` |
| M09-01..04 | NOT MET | |
| M10-02 | NOT MET | |
| E03-01, E07-01 (STRIDE/SPOF, trace timeline) | NOT MET | |
| E04-01 audit trail | PASS | hash chain intact, DB trigger blocks update/delete |
| Roles / CSRF / least privilege | PASS | 50 checks in grc-update.sh |

## Blue
| ID | Status | Notes |
|---|---|---|
| M05-01 FortiGate/OPNsense ingest | NOT MET | no device connected |
| M05-02 Windows/AD | NOT MET | AD VM not running |
| M05-03 Linux logs | PARTIAL | auth (PAM `su`) from LIN01 live; no auditd |
| M05-04 normalizer | OFFLINE | unit tests |
| M06-01/02 detection | PARTIAL | rules + forest; combined recall 0.258 / FPR 0 on test set (see detection page) |
| M06-03 explanations | PARTIAL | nearest-neighbour / feature-increase, no SHAP |
| M06-04 LLM triage | NOT MET | `AI_PROVIDER` disabled, no key |
| M06-05 confusion matrix | OFFLINE | `evaluation-v2.json`, rendered on Detection page |
| M07-01 response drivers | PARTIAL | dry-run/fixture drivers |
| M07-02/03 response policy | OFFLINE | `policy.py` tests |
| M07-04 KPIs to GRC | PASS | MTTD/MTTR in incident receipts accepted by GRC |
| E02-01 drift | PARTIAL | measured offline |

## Known gaps to close next
SARIF intake, M08/M09 (needs ADR decisions), M12-03 breach clock, FortiGate/OPNsense + AD connectivity, LLM key.
