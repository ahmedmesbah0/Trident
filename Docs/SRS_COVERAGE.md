# SRS coverage, Blue Team and GRC

Checked on 2026-12-26 against `Requirments_Docs/CNC_418_411_419_Enterprise_SRS.docx`. IDs and names are the SRS ones. Red Team modules (M02 to M04, E01) are out of scope here.

| Status | Meaning |
|---|---|
| **LIVE** | Works on the lab servers and was checked there |
| **OFFLINE** | Works in tests or on synthetic data only |
| **PARTIAL** | Part of the requirement works. The note says what is missing |
| **MISSING** | Not built, or needs something we do not have |

Of the 38 Blue, GRC and shared features below, 31 are live, 6 are partial, 1 is tested offline only and none is missing. The seven bonus modules are listed separately.

## How to repeat the checks

| Check | Command | Last result |
|---|---|---|
| Blue unit tests | `python -m unittest discover -s tests` | 69 passed, on the laptop, on blue-soc and in the Docker image |
| GRC unit tests | `python GRC/tests/test_domain.py`, `test_knowledge.py`, `test_resilience.py` | 58 passed |
| GRC live checks | `bash lab/ct/grc-deploy.sh --check` | 125 passed, on an empty database beside the live one |
| Attack, alert, block, rollback | `bash lab/ct/containment-e2e.sh` | see [evidence](../evidence/live/T-0027/20261226/README.md) |
| Password spray on the domain controller, refused block | `lab/win/spray.ps1`, then `lab/ct/protected-e2e.py` | see [evidence](../evidence/live/T-0018/20261226/README.md) |
| DNS tunnel, alert, block, rollback | `bash lab/ct/containment-e2e.sh tunnel` | see [evidence](../evidence/live/T-0030/20261226/README.md) |
| Confusion matrix on the live lab | [lab/dataset](../lab/dataset/README.md) | see [evidence](../evidence/live/T-0020/20261226/README.md) |
| All Docker files, on a machine made for it | `lab/docker-check.sh` | see [evidence](../evidence/live/T-0012/20261226/docker.txt) |
| Screens | `python lab/ct/screenshots.py OUT` | [evidence/screens](../evidence/screens) |

## M01 Shared exchange

| ID | Status | Notes |
|---|---|---|
| M01-01 Asset registry | LIVE | 16 synthetic assets, four of them real lab machines, with owner, role, tier and dependencies. The list is a reviewed file, not editable in the console |
| M01-02 Asset profile API | LIVE | All seven fields, p95 under 500 ms. Blue uses it for host and firewall events |
| M01-03 Exercise tags | OFFLINE | Tags are stored apart from events and never reach the model. The labelled lab runs use the same tags table, filled after collection. No tagged Red traffic has been seen live |
| M01-04 Findings API | LIVE | JSON and SARIF 2.1.0. Findings without proof are refused. Tested with fixtures, not yet with the Red team's own export |
| M01-05 Incident API | LIVE | Real LIN01 containment, two revisions, times and explanation stored in GRC |
| M01-06 Separate workspaces | PARTIAL | Analyst, approver, risk owner, CISO and auditor have separate rights and logs. No Red operator or admin workspace |

## M05 to M07 Blue Team

| ID | Status | Notes |
|---|---|---|
| M05-01 Two perimeter sources | LIVE | FortiGate and OPNsense send syslog. Only events that touch a lab address are kept, without device identifiers. OPNsense also sends the DNS queries of LIN01 and LIN02 |
| M05-02 Windows and AD | LIVE | DC01 and WS01 in the domain `trident.lab` send logon, Kerberos, process, registry and WMI events. The collector and Sysmon used 1.4 to 3.5 % CPU on WS01. Both systems are not activated |
| M05-03 Linux and auditd | LIVE | LIN02 sends logins, sudo, cron, systemd and sudoers changes, root commands and outbound connections. LIN01 is a container, so it sends logins only |
| M05-04 One event schema | LIVE | FortiGate, OPNsense, Windows and Linux events share one schema and one GRC asset ID. The ATT&CK hint is filled for the few records that point to one technique, such as cron, systemd, sudoers and WMI. The original record is kept for all but the FortiGate, where identifiers are removed |
| M06-01 Correlation rules | LIVE | Password spray, cron change, sudoers change and DNS tunnel each opened one live case and stayed quiet on harmless activity. The DNS names come from the OPNsense resolver, because no test traffic may cross the production FortiGate. The admin list for the second half of the sudo rule is not set |
| M06-02 Behavioural ML | PARTIAL | A forest was trained and tested on balanced runs from the live lab, with login and DNS features. It is an offline result. The SOC runs a nearest-neighbour model that compares each minute with earlier ones of the same feed. No lateral movement graph |
| M06-03 Explanations | LIVE | Every alert names the strongest signal, the comparison and its evidence IDs. Feature differences are used, not SHAP |
| M06-04 LLM triage | PARTIAL | OpenRouter writes a summary from counts only. ATT&CK notes and the asset tier are added by local code. There is no vector retrieval |
| M06-05 Confusion matrix | LIVE | 84 held-out windows of Windows, Linux and network feeds. Rules or model: 29 TP, 41 TN, 1 FP, 13 FN, precision 0.967, recall 0.690. Ten thresholds compared. The labels come from Blue self-tests |
| M07-01 Neutral actions | PARTIAL | One "block IP" intent runs live on OPNsense. The FortiGate, Proxmox, AD and nftables drivers were never run against a real target |
| M07-02 Tiered autonomy | PARTIAL | Human approval works live with a second person. Automatic action on tier 3 and 4 is off, because a recall of 0.69 in one lab is no basis for it |
| M07-03 Protected list | LIVE | Domain controller, gateways, SOC, GRC and hypervisor cannot be targeted. A live request to block DC01 was refused, with no approval and no driver call |
| M07-04 Patch check and times | PARTIAL | MTTD, MTTC and MTTR reach GRC. A Red proof has not been re-run against a block |

## M08 to M12 GRC

| ID | Status | Notes |
|---|---|---|
| M08-01 Core standards | LIVE | Seven frameworks, 55 clauses. They are project summaries with citations. ISO text is licensed. PDPL article numbers are not yet verified |
| M08-02 Unseen regulation | LIVE | PDF, Word and text, page citations, SHA-256, instant search. An analyst can correct or reject a clause. Scanned pages need OCR, which is not included |
| M08-03 Policy levels | LIVE | Executive policy, control standard and SOP, approved by the CISO |
| M08-04 AI registry | LIVE | Red and Blue models with gaps worked out from the stated facts |
| M09-01 Mapping | LIVE | All four relation types, many to many. A person confirms each one |
| M09-02 Mapping reasons | LIVE | Shared duties and different limits are written out. Search score only sorts the list |
| M09-03 Gaps and drift | LIVE | Numeric gaps, and drift from verified Red findings |
| M09-04 Traceability | LIVE | Clause, control, policy, evidence, risk |
| M10-01 Risk methods | LIVE | NIST 800-30, ISO 27005, OCTAVE Allegro, CRAMM, EBIOS and MEHARI, as simplified project profiles with visible weights |
| M10-02 SPOF and STRIDE | LIVE | Rules propose, an analyst reviews. Verified findings cannot be dismissed. No LLM is used |
| M10-03 Red raises risk | LIVE | LIN01 residual 3.0 to 7.5 after a verified two-step chain |
| M10-04 Blue lowers risk | LIVE | 7.5 to 5.25 after containment |
| M11-01 Four strategies | LIVE | Mitigate, transfer, avoid, accept |
| M11-02 Budget optimizer | LIVE | Exact search. Budget 60000 gives S01, S02, S05, S06 |
| M11-03 CISO sign-off | LIVE | Acceptance and policy exceptions wait in PENDING_CISO_APPROVAL and need a written reason |
| M12-01 BIA maths | LIVE | A plan over RTO + WRT <= MTD is refused. RPO is checked on its own |
| M12-02 Recovery site and SLA | LIVE | Site by MTD, RPO and budget. SLA audit finds vague, weak, missing and conflicting terms |
| M12-03 Breach clock | LIVE | GDPR 72 h and PDPL countdowns, CSIRT roles, draft notice. The platform sends nothing. PDPL deadlines are not yet verified against the Official Gazette |
| M12-04 After-action review | LIVE | Times scored against targets per tier, policy suggestions, sign-off |

## Bonus modules

| ID | Status | Notes |
|---|---|---|
| E02-01 Concept drift | OFFLINE | Measured on changed synthetic data. In the live runs the rule missed slow and split DNS tunnels and the model caught 5 of those 8. Automatic action stays off |
| E03-01 Conflicting laws | LIVE | Both citations shown side by side, the CISO decides |
| E04-01 RBAC and audit | PARTIAL | Each console enforces roles. The GRC log is hash-chained. There is no single sign-on |
| E05-01 Token costs | PARTIAL | Tokens and latency per AI call, with a fixed cap. No unit economics |
| E06-01 AI fallback | PARTIAL | Falls back to the local explanation. The second provider has no key |
| E07-01 Trace view | LIVE | One timeline per asset, from finding to signed review |
| E08-01 Failure handling | PARTIAL | Repeats, late events, bad JSON and a GRC outage are handled. No live evasion round |

## Decisions that differ from the design documents

| Design document says | Built | Why |
|---|---|---|
| pgvector and embeddings | BM25 plus rules | Every answer can be explained and repeated. No provider was approved |
| LLM writes mapping reasons | Code writes them | The SRS forbids relying on similarity, and a wrong legal reason is worse than a plain one |
| SQLAlchemy and Alembic | SQL created at start-up | Small schema. Changes must stay additive until migrations exist |
| OPNsense inside a VLAN design | OPNsense guards the lab bridge, WAN on vmbr0 | New VLANs on the real FortiGate would touch the live network |
| OPNsense syslog on UDP 5515 | Both firewalls on 5514, told apart by sender address | One listener |
| Store all FortiGate logs | Only events that touch the lab, with a fixed field list | It is a production firewall. Its data stays inside the lab and never reaches the external AI |

## What is needed to close the gaps

1. A spare or virtual FortiGate for the second firewall driver. The current one is production, so the project only receives its logs and never changes it.
2. The Red team's own findings and one tagged attack run.
3. Labelled runs by someone other than Blue, on more days, to confirm the confusion matrix.
