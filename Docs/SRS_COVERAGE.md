# SRS coverage — Blue Team + GRC (verified 2026-12-18, updated after M08/M09)

Scope: only the Blue (CNC 411) and GRC (CNC 419) parts of `Requirments_Docs/CNC_418_411_419_Enterprise_SRS.docx`.
Status words: **PASS** = verified live in the lab CTs; **OFFLINE** = verified by unit tests/fixtures only; **PARTIAL**; **NOT MET** = not built or needs hardware/keys we do not have. Nothing here is marked done without evidence.

Live evidence: `lab/ct/grc-m08m09.py` (39 PASS: SARIF, M08, M09),  `lab/ct/grc-probes.py` (21 PASS, ran in CT 4114), `lab/ct/grc-e2e.py` (22 PASS), `lab/ct/grc-update.sh` (50 PASS), unit tests (49 Blue + 13 GRC), screenshots in `evidence/screens/` (`lab/ct/screenshots.py`).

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
| M01-04 findings intake | PASS | JSON and SARIF 2.1.0 accepted; SARIF without proof, wrong version or wrong token rejected (`lab/ct/grc-m08m09.py`). Profile: every result needs the contract's evidence fields in `properties` |
| M01-05 incident intake, idempotency (E08) | PASS | dup 200, conflict 409, stale revision / bad timeline / bad MTTD 422 |
| M01-06 | PARTIAL | |
| M10-01 risk methodology | PARTIAL | one methodology (NIST 800-30-lite) |
| M10-03/04 residual risk + deterministic recompute from receipts | PASS | e2e |
| M11-01/02/03 BIA RTO/WRT/MTD/RPO + optimizer | PASS | e2e: budget 60000 → S01,S02,S05,S06, 55.85→30.86 |
| M12-01 AAR draft | PASS | facts only |
| M12-02 SLA auditor | NOT MET | |
| M12-03 breach clock | NOT MET | |
| M12-04 AAR | PARTIAL | draft only |
| M08-01 core knowledge base | PARTIAL | all 7 frameworks loaded (55 seed clauses, project paraphrases with citations, not licensed text); PDPL article numbers marked unverified |
| M08-02 unseen PDF ingestion | PARTIAL | text and simple PDF, page-cited clauses, instant BM25 index, proposals; scanned/compressed PDFs refused with a clear message |
| M08-03 policy hierarchy | PASS | Executive → Standard → SOP, clause-cited, deterministic template, CISO approval |
| M08-04 AI model registry | PASS | Red and Blue models, derived ISO 42001/PDPL/GDPR gaps. Asset inventory itself stays static `assets.json` |
| M09-01 many-to-many mapping | PASS | 28 curated mappings, all four relation types, human confirm/reject; Equivalent never auto-proposed |
| M09-02 rationale | PASS | each mapping has written rationale; upload proposals justified by shared obligations and numeric differences, BM25 only orders |
| M09-03 gap and drift | PASS | numeric gaps incl. inherited through mappings, drift from verified Red findings (control parameters are synthetic) |
| M09-04 traceability | PASS | clause → control → policy → Red/Blue receipts → risk items |
| M10-02 | NOT MET | |
| E03 conflict adjudication (OQ-04) | PASS | retention conflicts show both citations, CISO decides with reason |
| E03-01 STRIDE/SPOF, E07-01 trace timeline | NOT MET | |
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
M12-03 breach clock, FortiGate/OPNsense + AD connectivity, LLM key.
