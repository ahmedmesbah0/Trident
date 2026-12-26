# PRD — TRIDENT Blue Team (CNC 411)

> **State on 2026-12-26.** OPNsense (VM 4111), blue-soc, LIN01 and GRC run on the server, and the FortiGate 80E sends its logs. The design below is the target. [SRS_COVERAGE](SRS_COVERAGE.md) says what works, what differs and why, and [TASKS](TASKS.md) holds the evidence.

**Course lab revision · user direction** — New Linux CTs only. Existing personal guests are excluded. Historical VM plans below are inactive for this deployment. Initial assumption for T-0003 is two unprivileged Ubuntu 24.04 containers on an internal bridge with no uplink or gateway. LIN01 uses a temporary 10.41.20.41/24 alongside blue-soc 10.41.20.20/24. Windows AD, native OPNsense and physical FortiGate traversal remain uncovered by this topology.

**Product:** Vendor-agnostic, AI-augmented Blue Team detection and response pipeline
**Owner:** Ahmed Mesbah (Blue Team lead, team TRIDENT)
**Status:** Draft v0.1 — 2026-12-18 — for team review
**Codebase:** `github.com/ahmedmesbah0/hataba`, branch `blue/live-incidents` (latest Blue work)

## 0. How to read this document

Every requirement cites its source so nothing here is invented:

| Tag | Source |
|---|---|
| `M05-01` … `M07-04`, `M01-xx`, `E02-01` | Enterprise SRS (CNC 418/411/419) feature IDs |
| `B§n` | Capstone handout, Project B (CNC 411), section n |
| `Bonus§n` | Capstone handout, Integrated Bonus Challenge, section n |
| `PROP` | TRIDENT Preliminary Project Proposal (Step 3) |
| `CONTRACT` | TRIDENT Team Contract (Step 2) |
| `POLICY` | Dr. Hataba's policy note on n8n / workflow tools |
| `REPO` | What already exists in the Hataba repository |
| **[ASSUMPTION]** | Not stated in any source. Must be confirmed by the team or instructor. |

## 1. Problem

Detection, response and governance usually run on disconnected tools. An attack seen by the firewall does not reach the analyst with context, containment is not audited, and the risk register never hears about it (`PROP §1.1`). The Blue Team must prove, in a live lab, that telemetry from multi-vendor network gear and mixed Windows/Linux hosts can be normalized, explained, contained safely, and reported to GRC (`B§1`).

## 2. Goals

| ID | Goal | Source |
|---|---|---|
| G1 | Collect and normalize logs from ≥2 perimeter vendors + Windows/AD + Linux into one schema | `M05-01..04`, `B§2.1` |
| G2 | Detect multi-stage attacks with rules + behavioral ML, with an explanation on every alert | `M06-01..03`, `B§3` |
| G3 | Measure detection with a labeled confusion matrix and a sensitivity vs. false-alarm study | `M06-05`, `B§3` |
| G4 | Contain through vendor-neutral, reversible actions with human approval for high impact | `M07-01..03`, `B§2.3`, `B§4C` |
| G5 | Exchange data with Red and GRC through the frozen contracts (API-01..04) | `M01-02..05`, `B§5` |
| G6 | Demonstrate 3 live multi-stage scenarios (network, Windows/AD, Linux) | `B§2.4`, `B§7B` |

## 3. Non-goals

- No Red Team or GRC backend (owned by Ziad and Youssef) (`CONTRACT §1`, `REPO plan/plans.md`).
- No production network bridging, ever (`B§6`, `CONTRACT §6`).
- No CNN/LSTM requirement (`PROP §1.3`).
- n8n (if used) only routes approvals/alerts; it never replaces ML, XAI, RAG or decision code (`POLICY`).
- No real PII; all identities and assets are synthetic (`SRS A-01`, `M01-01`).

## 4. Users and roles

| Role | Needs | Source |
|---|---|---|
| SOC Analyst | Inbox of alerts with severity, explanation and evidence timeline | `M01-06`, `M06-03` |
| Approver (CISO / risk owner) | Sees the XAI rationale at approval time, approves or denies one action | `M07-02`, `B§4C` |
| Admin | Storage/feed health, audit logs | `M01-06` |
| Red Team (peer system) | Sends verified findings, tags traffic | `M01-03`, `M01-04` |
| GRC (peer system) | Publishes asset profiles, receives incidents | `M01-02`, `M01-05` |

## 5. Lab context (what we actually have)

| Item | Detail | Source |
|---|---|---|
| Hypervisor | Proxmox VE on a Dell PowerEdge R730xd | Step 1 research §1.4 |
| Perimeter #1 | Fortinet FortiGate 80E | Step 1 research §1.4 + user message |
| Perimeter #2 | **[DECISION 2026-12-18, Ahmed]** OPNsense VM (open source, built-in Suricata) on Proxmox | `M05-01` needs two sources; SRS lists "Suricata/pfSense" as valid |
| Endpoints | Windows Server AD DC + Windows client VM + Linux VMs | `PROP §3.1` |

## 6. Functional requirements

### 6.1 Telemetry (Module M05) — P0

| Req | Requirement | Acceptance (how we prove it) |
|---|---|---|
| `M05-01` | Ingest syslog from FortiGate **and** a second perimeter source | Live FortiGate traffic + DNS log line and live OPNsense/Suricata line both appear as normalized events; one corrupt line goes to quarantine; unplugging one feed shows "degraded visibility" (`REPO task/T-0005`) |
| `M05-02` | Windows Security + Sysmon: 4624/4625, 4769, 4688, WMI/registry persistence | Events from DC01 and WS01 arrive; collector CPU/memory overhead measured before/after |
| `M05-03` | Linux auth.log, syslog, auditd: sudo, cron/systemd persistence, outbound sockets | auditd rule hits from LIN VMs arrive with host_id and user |
| `M05-04` | Normalize to `timestamp_utc, src_ip, dst_ip, host_id, user, process, mitre_hint, raw_log` | Every source maps to this schema; nulls preserved; bad timestamps quarantined |

### 6.2 Detection & XAI (Module M06)

| Req | Pri | Requirement | Acceptance |
|---|---|---|---|
| `M06-01` | P1 | Correlation rules for multi-stage signatures (T1558.003, T1110.003, T1557.002) | Ordered sequence fires; reversed/expired/benign sequences do not |
| `M06-02` | P1 | Behavioral ML on auth burst rate, DNS entropy, lateral-movement features, trained on balanced benign/malicious data | Train/val/held-out split by whole exercise run; seed and versions recorded |
| `M06-03` | P0 | Every detection and response recommendation carries an explanation: features, log evidence, reasoning — not a bare score | No alert can be saved without an explanation record |
| `M06-04` | P1 | LLM/RAG brief using MITRE ATT&CK + GRC asset criticality | Brief cites evidence IDs; falls back to template on failure; LLM never authorizes action (`SRS A-03`) |
| `M06-05` | P0 | Confusion matrix: TP, TN, FP, FN, Precision, Recall, F1, Accuracy + threshold sweep | Results in report body, not appendix (`B§3`) |
| `E02-01` | P2 | Concept drift: unseen variant is flagged low-confidence and fails safe | No disruptive auto-containment on drifted input (`REPO evidence/live/T-0020/20261226`) |

### 6.3 Response / SOAR (Module M07)

| Req | Pri | Requirement | Acceptance |
|---|---|---|---|
| `M07-01` | P1 | One intent (`block_ip`, `isolate_host`, `disable_user`) → many drivers (FortiGate REST, 2nd firewall, Linux nftables, Windows Firewall, AD disable, Proxmox NIC link-down) | Same `block_ip` intent executed on both firewall vendors without changing detection code |
| `M07-02` | P0 | Auto-execute low-impact actions on Tier 3/4 when confidence ≥ validated threshold; human approval for Tier 1/2 and any high-impact action | Decision table tests below/at/above threshold per tier (`REPO plan/tests.md`) |
| `M07-03` | P0 | Protected allowlist: DCs, gateways, SIEM, GRC, management | Any action on protected assets is denied with zero driver calls, even with approval |
| `M07-04` | P1 | Re-test Red PoC against the deployed rule (virtual patch) and export mttd/mttc/mttr | Reassessment linked to original finding; incident delivered to GRC |

### 6.4 Interoperability (Module M01, Blue's part)

| Req | Blue behavior |
|---|---|
| `M01-02` API-01 | Consume `GET /api/v1/assets/profile` (asset_id, hostname, ip_or_url, criticality_tier, mtd_minutes, rpo_minutes, applicable_standards); stale (>5 min) profile blocks auto-action |
| `M01-03` API-02 | Preserve `X-Exercise-Run-ID` / `X-Attack-Stage` in a separate table; **never** an ML feature (`DEP-02`) |
| `M01-04` API-03 | Accept Red findings as JSON or SARIF 2.1.0; reject unverified |
| `M01-05` API-04 | Send incident_id, exercise_run_id, target_asset, mitre_technique_id, mttd_sec, mttc_sec, mttr_sec, containment_action, residual_status |
| `M01-06` | Analyst / Approver / Admin separation with audit log |

## 7. Non-functional requirements

| ID | Requirement | Source |
|---|---|---|
| NFR-1 | All activity inside isolated Proxmox VLANs/Docker networks; no route to university/production | `B§6`, `SRS A-02` |
| NFR-2 | Standalone (fixtures) and Integrated (live HTTP) modes | `SRS A-04` |
| NFR-3 | All timestamps UTC ISO-8601 `Z`; NTP on every VM and the FortiGate | `CONTRACT §5`, `PROP §6.1` |
| NFR-4 | API-01 lookup < 500 ms | `M01-02` |
| NFR-5 | Idempotent APIs: 201 new / 200 repeat / 409 conflict / 422 invalid | `REPO README` |
| NFR-6 | No secrets in Git; `.env` ignored; gitleaks clean | `CONTRACT §4` |
| NFR-7 | Reproducible with Docker Compose | `B§7C` |
| NFR-8 | Endpoint collectors must not degrade hosts; measure CPU/RAM | `M05-02`, `B§4A` |

## 8. Live scenarios (must demo all three) — `B§2.4`, `PROP §4`

| # | Domain | ATT&CK | Signals | Containment | Benign look-alike |
|---|---|---|---|---|---|
| S1 | Network | T1071.004 DNS tunneling | High-entropy qnames in FortiGate DNS logs + flows through 2nd firewall | FortiGate `block_ip` (auto if tier 3/4) | Normal DNS / long CDN names |
| S2 | Windows/AD | T1110.003 password spraying (+ T1558.003 optional) | Burst of 4625 across many users, then 4624 | `disable_user` on test account (approval) | Routine mistyped logins |
| S3 | Linux | T1053.003 cron + T1548.003 sudo | auditd cron watch + unusual process | `isolate_host` via Proxmox NIC link-down (approval) | Authorized maintenance cron |

## 9. Success metrics — `PROP §5`

- Detection: TP/TN/FP/FN, precision, recall, F1, accuracy, FPR; rules-only vs rules+ML vs unseen variant.
- Response: MTTD, MTTC, MTTR per incident in seconds; unresolved stages marked null, never zero.
- Safety: incorrect containment count, approval compliance, rollback success, overhead.
- No numeric target is claimed before testing (`PROP §5`).

## 10. Deliverables — `B§7`, `B§8`

8–10 page PDF report · 3–5 min narrated video · reproducible GitHub repo · 5–7 min live presentation + Q&A · joint Purple Team exercise.

## 11. Current state vs. gap (from the repo)

| Area | Done in repo (fixture / local) | Gap for the live Proxmox + FortiGate lab |
|---|---|---|
| FortiGate parsing | Native key=value UDP listener in `collect.py` | Drops src/dst IP, user, device time; needed for `M05-04` and for blocking |
| 2nd perimeter | Cisco ASA parser exists | OPNsense/Suricata parser needed (OPNsense chosen) |
| Windows/Linux | Collector reads local Windows host + WSL | Must run on Proxmox VMs and post to the SOC VM |
| Drivers | `blue/drivers.py` `Recorder` is simulated; Docker nftables lab works | Real FortiGate REST, OPNsense, Proxmox, AD, nftables drivers |
| ML / XAI / policy | Implemented and tested on synthetic data | Retrain/evaluate on labeled data from the real lab |
| APIs | OpenAPI + fixtures + mocks | Witnessed exchange with Red and GRC |

## 12. Open questions

1. ~~2nd perimeter vendor~~ Decided: OPNsense (Ahmed, 2026-12-18). Optional: tell the instructor, since SRS M05-01 lists Suricata/pfSense-type sources as valid.
2. The FortiGate is a production firewall. Its version and settings are kept out of this repo. The project only receives its logs.
3. Decision by project request — selectable OpenRouter and Google Gemini, counts only, local fallback during isolation (`OQ-01`).
4. Who owns the Windows collector vs. Linux collector (proposed: Ziad / Youssef per `REPO plan/plans.md`).
