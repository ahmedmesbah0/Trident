# SRS coverage, Blue Team and GRC

Checked on 2026-12-27 against `Requirments_Docs/CNC_418_411_419_Enterprise_SRS.docx`. IDs and names are the SRS ones. Red Team modules (M02 to M04, E01) are out of scope here.

| Status | Meaning |
|---|---|
| **LIVE** | Works on the lab servers and was checked there |
| **OFFLINE** | Works in tests or on synthetic data only |
| **PARTIAL** | Part of the requirement works. The note says what is missing |
| **MISSING** | Not built, or needs something we do not have |

Of the 38 Blue, GRC and shared features below, 34 are live, 3 are partial, 1 is tested offline only and none is missing. The seven bonus modules are listed separately.

## How to repeat the checks

| Check | Command | Last result |
|---|---|---|
| Blue unit tests | `python -m unittest discover -s tests` | 93 passed |
| Recorded Red export and paired Blue fixture | [Server rehearsal](../demo/README.md) | Two Red receipts, one Blue receipt, duplicate acknowledged |
| GRC unit tests | `python grc/tests/test_domain.py`, `test_knowledge.py`, `test_resilience.py`, `test_advisor.py` | 68 passed |
| GRC live checks | `bash lab/ct/grc-deploy.sh --check` | 125 passed on 2026-12-27, on an empty database beside the live one |
| GRC language model: unseen circular, mapping, question, policy, threats, planted instruction | `bash lab/ct/grc-deploy.sh --ai` | passed, see [evidence](../evidence/live/T-0040/20261227/README.md) |
| RAG retrieval, words against meaning | `lab/ct/grc-rag-eval.py` on trident-grc | see [evidence](../evidence/live/T-0040/20261227/README.md) |
| Seven attacks with a harmless control each: alert, playbook, action, rollback, GRC record | `bash lab/ct/playbook-e2e.sh tunnel\|sudoers\|cron\|spray\|kerberoast\|arp\|lateral release` | all passed, [runs](../evidence/live/T-0027/20261227/README.md) |
| Refused block of the domain controller | `lab/ct/protected-e2e.py` on blue-soc, after the spray | passed, [runs](../evidence/live/T-0027/20261227/README.md) |
| AI brief, token limit, administrator page | `lab/ct/brief-e2e.py` on blue-soc | passed, see [evidence](../evidence/live/T-0021/20261227/README.md) |
| Confusion matrix on the live lab | [lab/dataset](../lab/dataset/README.md) | see [evidence](../evidence/live/T-0020/20261226/README.md) |
| Compose rehearsal | [Definition](../compose.yaml) | Unexecuted. [Historical output](../evidence/live/T-0012/20261226/docker.txt) covers a different build |
| Screens | `python lab/ct/screenshots.py OUT` | [evidence/screens](../evidence/screens) |

## M01 Shared exchange

| ID | Status | Notes |
|---|---|---|
| M01-01 Asset registry | LIVE | 16 synthetic assets, four of them real lab machines, with owner, role, tier and dependencies. The list is a reviewed file, not editable in the console |
| M01-02 Asset profile API | LIVE | All seven fields, p95 under 10 ms on the server. The standards follow the role of the asset, for example PCI DSS, GDPR and PDPL for web and API, ISO 42001 for the chatbot |
| M01-03 Exercise tags | OFFLINE | Tags are stored apart from events and never reach the model. The Red team has not sent a tagged attack. Incidents without a tag reach GRC as `untagged-<case>`, so nobody can take them for an exercise |
| M01-04 Findings API | LIVE | JSON and SARIF 2.1.0. A recorded Red export and a paired fixture both returned 201 via the temporary GRC API. Direct CT 4120 to CT 4114 delivery remains unverified |
| M01-05 Incident API | LIVE | Every containment sends two revisions with times, technique and explanation to GRC |
| M01-06 Separate workspaces | PARTIAL | Analyst, approver, administrator, risk owner, CISO and auditor have separate pages, rights and logs. The administrator sees feeds, roles, AI cost and the audit log, but no events. The Red operator workspace belongs to the Red team |

## M05 to M07 Blue Team

| ID | Status | Notes |
|---|---|---|
| M05-01 Two perimeter sources | LIVE | FortiGate and OPNsense send syslog. Only events that touch a lab address are kept, without device identifiers. OPNsense also sends the DNS queries of LIN01 and LIN02 |
| M05-02 Windows and AD | LIVE | DC01 and WS01 in the domain `trident.lab` send logon, Kerberos, process, registry and WMI events. The collector and Sysmon used 1.4 to 3.5 % CPU on WS01. Both systems are not activated |
| M05-03 Linux and auditd | LIVE | LIN02 sends logins, sudo, cron, systemd and sudoers changes, root commands and outbound connections. LIN01 is a container, so it sends logins only |
| M05-04 One event schema | LIVE | FortiGate, OPNsense, Windows and Linux events share one schema and one GRC asset ID. The ATT&CK hint is filled for the few records that point to one technique, such as cron, systemd, sudoers and WMI. The original record is kept for all but the FortiGate, where identifiers are removed |
| M06-01 Correlation rules | LIVE | Password spray, cron, sudoers, DNS tunnel, Kerberoasting and ARP spoofing each opened one live case and stayed quiet on a harmless look-alike. The admin list for the second half of the sudo rule is not set, because it would change the measured precision of that rule |
| M06-02 Behavioural ML | PARTIAL | Live: a nearest-neighbour model per feed (logon failures, DNS entropy and more) and a log-on graph that finds lateral movement, tested with WS01 to LIN02 to LIN01. The forest trained on balanced labelled runs is an offline result. The graph was not part of the labelled test set |
| M06-03 Explanations | LIVE | Every alert names the strongest signal, the comparison and its evidence IDs. Feature differences are used, not SHAP |
| M06-04 LLM triage | LIVE | Each case shows ATT&CK notes, found by BM25 in a reviewed file, and the GRC tier. On request OpenRouter writes a three-line brief from the technique, the tier, the notes and four counts. An answer without correct citations is refused. No vector search. FortiGate cases never leave the lab |
| M06-05 Confusion matrix | LIVE | 84 held-out windows of Windows, Linux and network feeds. Rules or model: 29 TP, 41 TN, 1 FP, 13 FN, precision 0.967, recall 0.690. Ten thresholds compared. The labels come from Blue self-tests |
| M07-01 Neutral actions | LIVE | Three intents on three real targets: block on OPNsense, isolate LIN02 with nftables, disable a user in Active Directory over LDAPS. Disabling stops new log-ons, an open session stays until it ends. The FortiGate and Proxmox drivers are code only |
| M07-02 Tiered autonomy | LIVE | A block on a tier 3 or 4 host runs by itself when the rule had a precision of 0.90 or more on the labelled runs (DNS tunnel 0.957, sudoers 0.923). The cron rule has 0.812, so it waits for a person, like isolation, disabling users and tier 1 and 2. Six automatic blocks an hour at most, with a pause button |
| M07-03 Protected list | LIVE | Domain controller, gateways, SOC, GRC and hypervisor cannot be targeted. A live request to block DC01 was refused, with no approval and no driver call |
| M07-04 Patch check and times | PARTIAL | MTTD, MTTC and MTTR reach GRC. A Red proof has not been re-run against a block |

## M08 to M12 GRC

| ID | Status | Notes |
|---|---|---|
| M08-01 Core standards | LIVE | Seven frameworks, 55 clauses. They are project summaries with citations. ISO text is licensed. PDPL article numbers are not yet verified |
| M08-02 Unseen regulation | LIVE | PDF, Word and text, page citations, SHA-256, instant search. RAG: BM25 and a local embedding model with pgvector find the closest clauses of other frameworks, and an LLM states each obligation and proposes mappings. Code refuses a quote, clause ID or number that is not in the source. Questions are answered from the clauses only, with citations. An analyst can correct or reject a clause. Scanned pages need OCR, which is not included |
| M08-03 Policy levels | LIVE | Executive policy, control standard and SOP, from a template or drafted by the LLM with a citation on every line, approved by the CISO |
| M08-04 AI registry | LIVE | Red, Blue and GRC models with gaps worked out from the stated facts |
| M09-01 Mapping | LIVE | All four relation types, many to many. A person confirms each one |
| M09-02 Mapping reasons | LIVE | Rules write out shared duties and different limits. The LLM adds a reason with a quote from both clauses. Code lowers "Equivalent" when the limits differ. A search score only sorts the list, and an AI mapping counts for coverage only after a person confirms it |
| M09-03 Gaps and drift | LIVE | Numeric gaps, and drift from verified findings. The findings are our own fixtures, not a Red team export |
| M09-04 Traceability | LIVE | Clause, control, policy, evidence, risk |
| M10-01 Risk methods | LIVE | NIST 800-30, ISO 27005, OCTAVE Allegro, CRAMM, EBIOS and MEHARI, as simplified project profiles with visible weights |
| M10-02 SPOF and STRIDE | LIVE | Rules find SPOFs and STRIDE categories. The LLM proposes further threats along a dependency path, and code checks that the path exists. An analyst accepts or rejects. Verified findings cannot be dismissed |
| M10-03 Red raises risk | LIVE | LIN01 residual 3.0 to 7.5 after a verified two-step chain. The chain is our own fixture, not a Red team export |
| M10-04 Blue lowers risk | LIVE | 7.5 to 5.25 after containment |
| M11-01 Four strategies | LIVE | Mitigate, transfer, avoid, accept |
| M11-02 Budget optimizer | LIVE | Exact search. Budget 60000 gives S01, S02, S05, S06 |
| M11-03 CISO sign-off | LIVE | Acceptance and policy exceptions wait in PENDING_CISO_APPROVAL and need a written reason |
| M12-01 BIA maths | LIVE | A plan over RTO + WRT <= MTD is refused. RPO is checked on its own |
| M12-02 Recovery site and SLA | LIVE | Site by MTD, RPO and budget. SLA audit finds vague, weak, missing and conflicting terms |
| M12-03 Breach clock | LIVE | GDPR 72 h and PDPL countdowns, CSIRT roles, draft notice. The platform sends nothing. PDPL deadlines are not yet verified against the Official Gazette |
| M12-04 After-action review | LIVE | Times scored against targets per tier, policy suggestions, a draft by the LLM from cited facts, sign-off by a person |

## Bonus modules

| ID | Status | Notes |
|---|---|---|
| E02-01 Concept drift | OFFLINE | Measured on changed synthetic data. In the live runs the rule missed slow and split DNS tunnels and the model caught 5 of those 8. The model only informs a person |
| E03-01 Conflicting laws | LIVE | Both citations shown side by side, the CISO decides |
| E04-01 RBAC and audit | PARTIAL | Each console enforces roles. The GRC log is hash-chained. There is no single sign-on |
| E05-01 Token costs | LIVE | Tokens, time and cost per call and per usable brief, a daily limit that is enforced for Blue and GRC together, all on the administrator page. The model is free, so the cost uses its public paid price: about $0.00015 a brief |
| E06-01 AI fallback | PARTIAL | Falls back to the local explanation, and in GRC to the rules. The second provider has no key. The free OpenRouter account allows 50 requests a day |
| E07-01 Trace view | LIVE | One timeline per asset, from finding to signed review |
| E08-01 Failure handling | PARTIAL | Repeats, late events, bad JSON and a GRC outage are handled. No live evasion round |

## Deliverables in SRS sections 4 to 7

| Item | Status | What is missing |
|---|---|---|
| Technical report, 8 to 10 pages | PARTIAL | `release/Blue.pdf` describes the fixture build of 13 December. It needs the live results. There is no GRC report |
| Demo video, 3 to 5 minutes | PARTIAL | `release/Blue.mp4` shows the fixture build. There is no GRC video |
| Business model canvas | PARTIAL | Blue only. Value proposition, KPIs, pricing, AI cost and AI governance are missing |
| Balanced repository work | PARTIAL | One contributor, no pull requests, branch not protected |
| Schema freeze and tag separation (DEP-01, DEP-02) | LIVE | OpenAPI contract in `contracts/`, tags in their own table |
| LLM hosting split (OQ-01) | LIVE | Detection, embeddings, search, scores and decisions are local. The external model writes incident briefs from counts, and GRC drafts from public or synthetic text, only on request |
| SOAR drivers (OQ-03) | LIVE | OPNsense API, nftables over SSH, LDAPS |
| Conflicting laws (OQ-04) | LIVE | See E03-01 |
| Red modules M02 to M04, E01 and OQ-02 | Not ours | No Red code was found in the repositories we can open |

## Decisions that differ from the design documents

| Design document says | Built | Why |
|---|---|---|
| Embeddings from a provider | A small open model on the GRC machine | GRC needs no internet, no text leaves for a search, and there is no daily limit |
| LLM decides mappings | LLM and rules propose, code checks, a person confirms | The SRS forbids relying on similarity, and a wrong legal reason is worse than none |
| SQLAlchemy and Alembic | SQL created at start-up | Small schema. Changes must stay additive until migrations exist |
| WinRM and PowerShell for Active Directory | LDAPS with a small client in `blue/directory.py` | No new package. The account may change one attribute in one test OU |
| Proxmox isolates a virtual machine | nftables on the host itself | The lab would need a route and a token to the hypervisor that also runs other systems |
| OPNsense inside a VLAN design | OPNsense guards the lab bridge, WAN on vmbr0 | New VLANs on the real FortiGate would touch the live network |
| OPNsense syslog on UDP 5515 | Both firewalls on 5514, told apart by sender address | One listener |
| Store all FortiGate logs | Only events that touch the lab, with a fixed field list | It is a production firewall. Its data stays inside the lab and never reaches the external AI |

## What is needed to close the gaps

1. The Red team's own findings and one tagged attack run (M01-03, M07-04, M09-03, M10-03).
2. Report, video and canvas for the live system.
3. A spare or virtual FortiGate for its driver. The current one is production, so the project only receives its logs.
4. Labelled runs by someone other than Blue, on more days, also for the new rules and the log-on graph.
