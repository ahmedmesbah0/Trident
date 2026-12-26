# TASKS — TRIDENT Blue Team (CNC 411) live lab

**Status:** v0.2, updated 2026-12-26 · Built only from [PRD.md](PRD.md), [TDR.md](TDR.md) and [TECHNICAL_WORKFLOW.md](archive/TECHNICAL_WORKFLOW.md)
**Rule against hallucination:** a task is ✅ only when its evidence file exists.

## How to use this file

| Field | Meaning |
|---|---|
| **Status** | ⬜ Not started · 🟨 Partial (code exists, fixture/local only, not live) · 🔄 In progress · ⛔ Blocked · ✅ Done (evidence saved) |
| **Owner** | Proposed. Taken from `plan/plans.md` in the repo; the team confirms. Everyone still reviews (`CONTRACT §2`) |
| **Req** | SRS feature ID it satisfies |
| **Ref** | Section in PRD / TDR / Workflow (WF) that defines it |
| **Old card** | Matching card in the repo's existing `task/T-00xx.md` (old numbering). The numbers below are new and **do not** equal the old ones |
| **Evidence** | Save under `evidence/live/T-xxxx/<run-id>/` so it never collides with the old `evidence/T-xxxx/` fixture folders |

**Definition of done (Ahmed, 2026-12-18): the project must really work.** A task that touches the lab is ✅ only after it ran against the real FortiGate / OPNsense / Proxmox / AD / Linux VMs. Fixture, mock or simulated runs keep the task at 🟨. The simulated `Recorder` driver may stay only as the dry-run mode for standalone grading (`SRS A-04`).

Update a task by changing its Status line and ticking its checkboxes. Do not change a task's scope without editing PRD/TDR first.

## Acceptance record

All 39 tasks have execution notes. On 2026-12-26 the board has 8 done, 24 partial, 6 blocked and 1 deferred. The Phase 6 and Phase 7 sections below keep the supplied grouping. A checked implementation substep only means code exists unless live evidence is linked. The user provided real startup and bidirectional ping output for CTs 4110 and 4113. The user requested two AI providers (OQ-01). ADR-5 remains opt-in.

Local reproduction for T-0012 through T-0029 and T-0033 through T-0039 is in [RUNBOOK.md](RUNBOOK.md). [Unit output](../evidence/local-review/tests.txt) includes historical fixture cases with older numbering. The new test names in `test_lab_mode.py` cover T-0013/14 parsing, T-0015/18 Linux ordering, T-0016/17/18/33 ingest and tags, T-0021 provider order and T-0027 policy boundaries. 45 local tests passed, including two-way broker failover using HTTP mocks and supervised rollback failure handling. [HTTP output](../evidence/local-review/smoke.txt) checks T-0012 and T-0015 access boundaries. No live vendor tests are implied by the fixture names.

T-0002–0006 · NFR-1, M01-01, M05-01..03. Local template in [pve-bridge.sh](../lab/pve-bridge.sh). No command file for the FortiGate is kept here, because it is a production firewall. `bash -n lab/pve-bridge.sh` passed. No device changes. Firmware, isolation, DNS visibility and reachability remain unverified.

## Summary board

| Task | Title | Phase | Owner | Status | Depends on |
|---|---|---|---|---|---|
| T-0001 | Confirm scope, vendor and versions | 0 Setup | Ahmed | 🟨 | – |
| T-0002 | Safety and isolation gate | 0 Setup | Ahmed | ⛔ | T-0001 |
| T-0003 | Proxmox course containers and internal bridge | 1 Infra | Ahmed | 🟨 | T-0002 |
| T-0004 | FortiGate VLANs, routing and logged policies | 2 Infra | Ahmed | ⛔ | T-0003 |
| T-0005 | FortiGate DNS visibility | 2 Infra | Ahmed | ⛔ | T-0004 |
| T-0006 | FortiGate syslog to blue-soc | 2 Infra | Ahmed | 🟨 | T-0004, T-0012 |
| T-0007 | FortiGate SOAR objects and API user | 2 Infra | Ahmed | ⛔ | T-0004 |
| T-0008 | Second perimeter (OPNsense) | 3 Infra | Ahmed | 🟨 | T-0003 |
| T-0009 | NTP and UTC everywhere | 2 Infra | Ahmed | 🟨 | T-0003 |
| T-0010 | AD domain, synthetic users, audit policy, Sysmon | 4 Endpoints | Ziad | ✅ | T-0003 |
| T-0011 | Linux auditd rules | 4 Endpoints | Youssef | ✅ | T-0003 |
| T-0012 | Deploy Blue stack on blue-soc | 5 Platform | Ahmed | ✅ | T-0003 |
| T-0013 | Upgrade FortiGate parser | 6 Code | Ahmed | 🟨 | T-0006 |
| T-0014 | OPNsense parser | 6 Code | Ahmed | ✅ | T-0008 |
| T-0015 | Remote host collectors (Windows + native Linux) | 6 Code | Ziad / Youssef | ✅ | T-0010, T-0011, T-0012 |
| T-0016 | Canonical schema and IP → asset mapping | 6 Code | Ahmed | 🟨 | T-0013, T-0015 |
| T-0017 | Exercise tags kept out of ML (live) | 6 Code | Ahmed | 🟨 | T-0016 |
| T-0018 | Correlation rules on live events | 6 Code | Ziad | ✅ | T-0016 |
| T-0019 | Collect labeled lab dataset | 7 Data | Youssef | ✅ | T-0018, T-0030..32 dry runs |
| T-0020 | Retrain ML, confusion matrix, threshold | 7 Data | Ziad / Youssef | ✅ | T-0019 |
| T-0021 | Explanations and RAG brief on live alerts | 6 Code | Ahmed | 🟨 | T-0018 |
| T-0022 | Driver interface + FortiGate block driver | 6 Code | Ahmed | 🟨 | T-0007 |
| T-0023 | Second-firewall block driver | 6 Code | Ahmed | 🟨 | T-0008, T-0022 |
| T-0024 | Proxmox isolate driver | 6 Code | Ahmed | 🟨 | T-0022 |
| T-0025 | AD disable-user driver | 6 Code | Ziad | 🟨 | T-0010, T-0022 |
| T-0026 | Linux nftables isolate driver | 6 Code | Youssef | 🟨 | T-0011, T-0022 |
| T-0027 | Policy wiring, protected list, independent probes | 6 Code | Youssef | 🟨 | T-0022..26 |
| T-0028 | Virtual patch validation + KPI export | 6 Code | Youssef | 🟨 | T-0027 |
| T-0029 | Witnessed API exchange with Red and GRC | 8 Integration | All | 🟨 | T-0028 |
| T-0030 | Scenario S1 — network DNS tunneling | 9 Live | All | 🟨 | T-0021, T-0027 |
| T-0031 | Scenario S2 — Windows/AD password spray | 9 Live | All | 🟨 | T-0021, T-0027 |
| T-0032 | Scenario S3 — Linux cron + sudo | 9 Live | All | 🟨 | T-0021, T-0027 |
| T-0033 | Failure, drift and unseen-variant tests | 9 Live | Ziad | 🟨 | T-0020, T-0030..32 |
| T-0034 | Endpoint overhead measurement | 9 Live | Youssef | 🟨 | T-0015 |
| T-0035 | Optional n8n alert/approval glue | 10 Optional | Ahmed | ⬜ | T-0027 |
| T-0036 | Technical report (8–10 pages) | 11 Deliver | All | ⛔ | T-0030..34 |
| T-0037 | Narrated demo video (3–5 min) | 11 Deliver | All | ⛔ | T-0030..32 |
| T-0038 | Presentation and defense rehearsal | 11 Deliver | All | 🟨 | T-0036 |
| T-0039 | Release and repository cleanup | 11 Deliver | Ahmed | 🟨 | T-0036, T-0037 |
| T-0040 | LLM and RAG for GRC | 5 AI | Ahmed | 🟨 | T-0021 |

Execution notes supersede earlier branch claims. See [decisions](../evidence/live/T-0001/decisions.md) and [runbook](RUNBOOK.md). Commands in notes are pending unless a result is recorded. Local checks never certify the lab.

---

## Phase 0 — Setup

### T-0001 · Confirm scope, vendor and versions
- **Status:** 🟨 · **Owner:** Ahmed · **Req:** M05-01, `OQ-01`, `OQ-03` · **Ref:** PRD §12 · **Old card:** T-0001
- **Execution** Recorded provider, vendor and the FortiOS and Proxmox versions from the user capture. The values are kept out of this repo. Ownership pending in `decisions.md`.
- **Do:**
  - [x] Perimeter vendor #2 = OPNsense (decided by Ahmed, 2026-12-18).
  - [x] Run `get system status` on the FortiGate 80E and write down the FortiOS version.
  - [x] Run `pveversion` on Proxmox and write down the version.
  - [x] Selectable OpenRouter and Gemini with counts-only disclosure (user direction, OQ-01).
  - [ ] Confirm task owners in GitHub Issues.
- **Done when:** decisions are written in `evidence/live/T-0001/decisions.md` and PRD §12 is updated.

### T-0002 · Safety and isolation gate
- **Status:** ⛔ · **Owner:** Ahmed · **Req:** NFR-1, M07-03 · **Ref:** WF Phase 0, `B§6` · **Old card:** T-0001
- **Execution** Protected list recorded. Await trunk and policy evidence, red-agent deny log and reviewer.
- **Do:**
  - [ ] FortiGate trunk port carries lab VLANs only.
  - [ ] No policy from VLANs 20–60 to `wan1`; final deny-all with logging.
  - [x] Write the protected list: DC01, blue-soc, grc, FortiGate, OPNsense, Proxmox.
- **Done when:** a red-agent ping/curl to an Internet address fails and is logged; screenshot of policies saved.

## Phase 1–3 — Infrastructure

### T-0003 · Proxmox course containers and internal bridge
- **Status:** 🟨 · **Owner:** Ahmed · **Req:** M01-01 · **Ref:** WF Phase 1, TDR §2
- **Execution** Revised CT-only deployment per user. [ct-start.sh](../lab/ct-start.sh) creates two new unprivileged guests on isolated vmbr411. [PVE output summary](../evidence/live/T-0003/20261218T164452Z/ct-start.md) confirms both running with bidirectional connectivity. Legacy VM steps below are inactive. Pending isolation verification and snapshots.
- **Update 2026-12-26** Every guest has a baseline or earlier snapshot plus `pre-containment`. LIN01 and the GRC container have no default route. The VM list below is not built.
- [x] Start CTs 4110 and 4113 and check both directions.
- [ ] Verify no physical uplink or default gateway and save clean CT snapshots.
- **Do:**
  - [ ] Create `vmbr1` VLAN-aware with VIDs 20 30 40 50 60.
  - [ ] Create VMs: blue-soc, grc, DC01, WS01, LIN01, LIN02, OPNsense, red-agent with the tags in WF Phase 1.
  - [ ] `qm snapshot <vmid> clean-baseline` for each VM.
- **Done when:** each VM reaches only its gateway; snapshot list saved.

### T-0004 · FortiGate VLANs, routing and logged policies
- **Status:** ⛔ · **Owner:** Ahmed · **Req:** M05-01 · **Ref:** WF 2.1–2.2
- **Execution** WF 2.1–2.2 pending. The FortiGate is a production firewall, so no VLAN, route or policy is created on it for this project. The project only receives its logs. No network changes.
- **Do:**
  - [ ] VLAN interfaces vl20/30/40/60 on the trunk port.
  - [ ] Static route to 10.41.50.0/24 via OPNsense 10.41.60.2.
  - [ ] Policies RED→CORP (scenario services), CORP→SOC (ingest), SOC→CORP (WinRM/SSH for drivers), all with `logtraffic all`.
- **Done when:** a red → LIN01 SSH attempt appears in FortiGate Log & Report → Forward Traffic.

### T-0005 · FortiGate DNS visibility
- **Status:** ⛔ · **Owner:** Ahmed · **Req:** M05-01, M06-02 (DNS entropy) · **Ref:** WF 2.3
- **Execution** WF 2.3 pending. Need DNS path preserving LIN02 attribution. Verify `show dnsfilter profile` and paired qname log.
- **Do:**
  - [ ] DNS filter profile `blue-dns` with `log-all-domain enable`.
  - [ ] Attach it to the CORP → transit/RED policy.
  - [ ] Point DC01 DNS forwarder so CORP queries cross the FortiGate.
- **Done when:** a lookup from LIN02 creates a FortiGate DNS log with a `qname` field.

### T-0006 · FortiGate syslog to blue-soc
- **Status:** 🟨 · **Owner:** Ahmed · **Req:** M05-01 · **Ref:** WF 2.4
- **Execution** WF 2.4 pending. Capture `sudo tcpdump -nn -A -i any -c 5 udp port 5514` only on blue-soc.
- **Update 2026-12-26** The FortiGate 80E sends to the OPNsense WAN address, which forwards to blue-soc UDP 5514. The path differs from WF 2.4 because no lab VLAN exists on the FortiGate. Only events that touch a lab address are stored. The logs arrive live, but the five sample lines cannot be saved here because the FortiGate is a production firewall, so the task stays partial. [Evidence](../evidence/live/T-0006/20261226/README.md).
- **Do:**
  - [ ] `config log syslogd setting` → server 10.41.20.20, UDP 5514, source-ip 10.41.20.1, format default.
  - [ ] Filter: severity information, forward + local traffic.
  - [ ] Check with `tcpdump -ni any udp port 5514` on blue-soc.
- **Done when:** 5 sample lines saved (synthetic lab data only) in `evidence/live/T-0006/`.

### T-0007 · FortiGate SOAR objects and API user
- **Status:** ⛔ · **Owner:** Ahmed · **Req:** M07-01, M07-03 · **Ref:** WF 2.5, TDR 5.7
- **Execution** WF 2.5 pending. Resolve management-only access vs SOC API target first. No token generated.
- **Do:**
  - [ ] Address `blue-placeholder` (192.0.2.254/32) and group `BLUE-QUARANTINE`.
  - [ ] Two top deny policies using the group, with logging.
  - [ ] Admin profile `blue-soar` (address read-write, policy read) + API user with trusted host blue-soc /32.
  - [ ] Store the key only in blue-soc `.env` as `FGT_TOKEN`.
- **Done when:** a read-only `curl` GET of the group returns 200 from blue-soc and fails from any other host.

### T-0008 · Second perimeter (OPNsense)
- **Status:** 🟨 · **Owner:** Ahmed · **Req:** M05-01 · **Ref:** WF Phase 3, TDR 5.1 · **Old card:** T-0005
- **Execution** WF 3 pending. Need OPNsense version and routed source preservation. Capture `sudo tcpdump -nn -A -i any -c 5 udp port 5515` on SOC.
- **Update 2026-12-26** OPNsense 26.7 runs as VM 4111 in front of the lab bridge. Deny by default, `BLUE_BLOCK` alias and rule, limited API user and syslog are live. Suricata, the VLAN 50/60 path and the red-agent test are not built, so the same attempt is not yet logged by both firewalls.
- **Do:**
  - [ ] WAN 10.41.60.2/29, LAN 10.41.50.1/24, logged allow rules red → CORP.
  - [ ] Suricata IDS on WAN.
  - [ ] Remote syslog to 10.41.20.20 UDP 5515 (filter + suricata).
  - [ ] Alias `BLUE_BLOCK` + top block rule; API key for a limited user.
- **Done when:** the same red → LIN01 attempt is logged by both OPNsense and FortiGate.

### T-0009 · NTP and UTC everywhere
- **Status:** 🟨 · **Owner:** Ahmed · **Req:** NFR-3 · **Ref:** WF 2.6
- **Execution** No shared NTP source confirmed. Compare `chronyc tracking`, `w32tm /query /status`, `diagnose sys ntp status` against WF 2.6.
- **Update 2026-12-26** WS01 takes its time from DC01. DC01 and LIN02 take theirs from OPNsense. The containers use the clock of the Proxmox host. The FortiGate is production and is not changed or measured, so the task stays partial.
- **Do:** [ ] same NTP source on FortiGate, OPNsense, Proxmox, Linux VMs; Windows via DC01. [ ] Record clock offsets.
- **Done when:** all offsets < 1 s recorded in evidence.

## Phase 4 — Endpoints

### T-0010 · AD domain, synthetic users, audit policy, Sysmon
- **Status:** ✅ · **Owner:** Ziad · **Req:** M05-02, M01-01 · **Ref:** WF 4.1, TDR 5.2 · **Old card:** T-0006
- **Execution** WF 4.1 pending. Need DC01/WS01 access, confirmed domain, delegated OU and approved Sysmon config. Check `auditpol /get /category:*`.
- **Update 2026-12-26** DC01 and WS01 run in `trident.lab` with 20 synthetic users, the audit GPO and Sysmon 15.31. All five event types are recorded for a test action. The disable right for a service account moves to T-0025. [Evidence](../evidence/live/T-0010/20261226/README.md).
- **Do:**
  - [x] Promote DC01, OU `Lab-TestUsers` with 20 synthetic users.
  - [x] GPO Advanced Audit: Logon, Kerberos Auth Service, Kerberos Service Ticket Ops, Process Creation (+command line), User Account Mgmt.
  - [x] Sysmon on WS01 with a community config; record version.
  - [x] Test SPN account (optional Kerberoast).
  - [ ] Delegate disable/enable on the OU to `svc-blue-soar`; WinRM on DC01 limited to blue-soc.
- **Done when:** 4624, 4625, 4769, 4688 and Sysmon 1 visible in Event Viewer for a test action.

### T-0011 · Linux auditd rules
- **Status:** ✅ · **Owner:** Youssef · **Req:** M05-03 · **Ref:** WF 4.2, TDR 5.3 · **Old card:** T-0007
- **Execution** WF 4.2 pending. Check `sudo auditctl -l` and `sudo ausearch -k cron -i` on both hosts. Sudo scope conflicts with timer requirements.
- **Update 2026-12-26** LIN01 is an unprivileged container and has no auditd. The kernel audit interface needs a VM.
- **Update 2026-12-26** LIN02 is a VM with the rules loaded, and `ausearch -k cron` finds the test edit. A rule for outbound connections was added. `svc-blue` moves to T-0026. [Evidence](../evidence/live/T-0011/20261226/README.md).
- **Do:** [x] install auditd on LIN02 (LIN01 is a container) [x] load `blue.rules` (cron, systemd, sudoers, rootcmd) [ ] user `svc-blue` with sudo limited to `nft`.
- **Done when:** `ausearch -k cron` shows a hit after editing a test cron file.

## Phase 5 — Platform

### T-0012 · Deploy Blue stack on blue-soc
- **Status:** ✅ · **Owner:** Ahmed · **Req:** NFR-2, NFR-7, M01-06 · **Ref:** WF Phase 5 · **Old card:** T-0003
- **Execution** Local Docker Desktop `docker compose -f compose.lab.yaml up -d --build` and `python smoke_lab.py` passed. See `evidence/local-review/smoke.txt`. Offline CT package prepared under `lab/ct/`. User transcript confirms CT preflight, package checksums and HTTP/HTTPS readiness. After the SQLite open error and restart, six HTTPS inserts succeeded and three session IDs matched the database. [CT evidence](../evidence/live/T-0015/20261218-191646/ingest.md). User confirmed a new stored LIN01 session and authenticated feed visibility via check.py. Docker held laptop port 18041. PowerShell dashboard.ps1 -CheckOnly selected 18141 and -LocalPort 18041 fell back to a free port. The CT still uses 18041. User confirmed successful analyst dashboard access from the laptop over the SSH tunnel. Full CT smoke and unit test evidence remains pending.
- **Update 2026-12-26** Runs as systemd services in CT 4110, not in Docker. All 69 unit tests pass there ([output](../evidence/live/T-0012/20261226/unit-tests.txt)) and so does the lab smoke test with TLS ([output](../evidence/live/T-0012/20261226/smoke-lab.txt)). `smoke.py` expects the Docker fixture data. It ran with every other Docker file of the repo in a temporary VM on the server ([output](../evidence/live/T-0012/20261226/docker.txt)). That test found two faults, both fixed: the GRC image did not build, and Compose reported Blue as ready too early.
- **Do:**
  - [ ] Install Docker + Python on blue-soc, clone `blue/live-incidents`.
  - [ ] `setup_lab.py`, `docker compose up -d --build`, `smoke.py`, unit tests.
  - [ ] Console only via SSH tunnel to 127.0.0.1:18041.
  - [x] Add Linux commands to the README (it has Windows paths only).
- **Done when:** smoke and unit tests pass on blue-soc; output saved.

## Phase 6 — Code

### T-0013 · Upgrade FortiGate parser
- **Status:** 🟨 · **Owner:** Ahmed · **Req:** M05-01, M05-04 · **Ref:** TDR 5.1 · **Old card:** T-0005
- **Execution** Implemented `blue/perimeter_live.py` device timestamps, original record, fields and entropy. See local tests. Real FortiGate samples absent.
- **Update 2026-12-26** Live lines from the FortiGate 80E are normalised. `test_real_device_lines` uses a synthetic FortiGate line, a lab OPNsense line and corrupt lines. A corrupt line is stored as a hash in quarantine. That was seen live for OPNsense only, so the task stays partial. [Evidence](../evidence/live/T-0006/20261226/README.md).
- **Do:**
  - [x] Use device time (`eventtime` or `date`+`time`+`tz`), keep receive time separately.
  - [x] Keep `devid, srcip, dstip, srcport, dstport, proto, action, policyid, qname, raw_log`.
  - [x] Count malformed datagrams per feed.
  - [ ] Unit tests with real lab sample lines + one corrupt line.
- **Done when:** two valid lines → two normalized events, corrupt line → quarantine (old T-0005 acceptance).

### T-0014 · OPNsense parser
- **Status:** ✅ · **Owner:** Ahmed · **Req:** M05-01 · **Ref:** TDR 5.1
- **Execution** Added RFC5424 IPv4 filterlog and timestamped EVE parser. Confirm actual framing with T-0008 capture.
- **Update 2026-12-26** A live blocked connection from LIN01 is stored with source, destination, port and action. [Evidence](../evidence/live/T-0014/20261226/README.md).
- **Do:** [x] parser for OPNsense `filterlog` CSV and Suricata alerts [x] `--vendor OPNsense` option [x] tests (local only).
- **Done when:** a live OPNsense block line becomes a normalized event with src/dst IP.

### T-0015 · Remote host collectors (Windows + native Linux)
- **Status:** ✅ · **Owner:** Ziad (Windows), Youssef (Linux) · **Req:** M05-02, M05-03 · **Ref:** TDR 5.2–5.3 · **Old cards:** T-0006, T-0007
- **Execution** Added host-specific HTTPS client, optional TLS listener config, Windows XML, native journal and audit reads. Added systemd and scheduled task definitions. CT-only su journal collector prepared in `lab/ct/auth.py`. Initial timeout followed by [verified LIN01 ingestion](../evidence/live/T-0015/20261218-191646/ingest.md). Six initial 201 receipts, three matching session IDs and a subsequent successful session and dashboard check. pam_systemd warning unresolved. Other hosts and auditd pending. Tail polling can miss bursts.
- **Update 2026-12-26** DC01, WS01, LIN01 and LIN02 all show in the console with host names and GRC tiers. The Windows collector is `lab/win/collector.ps1`, the Linux one `lab/ct/auth.py`. [Evidence](../evidence/live/T-0015/20261226/README.md).
- **Do:**
  - [ ] Add `--server` to `collect.py`; expose ingest only on the SOC VLAN interface with per-host credentials.
  - [ ] Windows: add `TargetUserName`, `IpAddress`, `ProcessName` to `read_events.ps1`; run as a scheduled task.
  - [ ] Linux: replace the `wsl.exe` call with native journalctl + audit log; run as a systemd service.
- **Done when:** events from DC01, WS01, LIN01, LIN02 show in the telemetry page with host names.

### T-0016 · Canonical schema and IP → asset mapping
- **Status:** 🟨 · **Owner:** Ahmed · **Req:** M05-04, M01-02 · **Ref:** TDR 5.4, ADR-5 · **Old card:** T-0008
- **Execution** `blue/ingest.py` gates ADR-5, normalizes, quarantines and checks mapped API-01 identity and latency. Unknown profiles stay stale. GRC map and approval pending.
- **Update 2026-12-26** Firewall events (by address) and host events (by name) now reach the same GRC asset. Windows and auditd events arrive in the same schema too ([evidence](../evidence/live/T-0015/20261226/README.md)). A FortiGate event cannot be shown here, because that firewall is production, so the task stays partial.
- **Do:**
  - [ ] Team decision ADR-5: store IP/user in lab mode (synthetic data).
  - [ ] Every source maps to `timestamp_utc, src_ip, dst_ip, host_id, user, process, mitre_hint, raw_log`.
  - [ ] Resolve IP → `asset_id` and tier via API-01; stale profile flagged.
- **Done when:** one event from each of the 4 source families shown in the same schema.

### T-0017 · Exercise tags kept out of ML (live)
- **Status:** 🟨 · **Owner:** Ahmed · **Req:** M01-03, `DEP-02` · **Ref:** TDR ADR-2 · **Old card:** T-0008
- **Execution** Separate `tags` table on collector ingress. Paired headers only. Direct Red traffic correlation still requires peer event IDs.
- **Do:** [ ] store `X-Exercise-Run-ID` / `X-Attack-Stage` from live Red traffic in the tags table [x] test: changing tags leaves features and score unchanged (local).
- **Done when:** test output saved; ready to show in the oral defense.

### T-0018 · Correlation rules on live events
- **Status:** ✅ · **Owner:** Ziad · **Req:** M06-01 · **Ref:** TDR 5.5 · **Old card:** T-0010
- **Execution** `blue/correlation.py` implements four TDR rules, configured limits required. No validated N/E/U or authorized maintenance context. PRD T1557.002 lacks a TDR rule definition.
- **Update 2026-12-26** All four rules fired on their live self-test and stayed quiet on the look-alike. R-NET-1 reads the names from the OPNsense resolver instead of the FortiGate, which is production. TDR 5.5 asks for two firewalls, here both records come from one. The admin list of R-LIN-2 is not set. [Evidence](../evidence/live/T-0018/20261226/README.md).
- **Update 2026-12-27** Kerberoasting, ARP spoofing and lateral movement added, each with a harmless control. [Evidence](../evidence/live/T-0027/20261227/README.md).
- **Do:** [x] R-NET-1, R-WIN-1, R-LIN-1, R-LIN-2 (R-WIN-2 optional) on canonical events [x] benign controls, live [x] reversed and expired controls (local tests).
- **Done when:** each rule fires on its attack and stays quiet on its look-alike.

### T-0021 · Explanations and RAG brief on live alerts
- **Status:** ✅ · **Owner:** Ahmed · **Req:** M06-03, M06-04 · **Ref:** TDR 5.5 · **Old card:** T-0012
- **Execution** Added OpenRouter/Gemini selection, failover, counts-only consent and evidence-linked local context. No keys or external calls. Local rule notes only, full RAG and screenshots pending.
- **Update 2026-12-26** Live counts-only summary through OpenRouter works. Every live alert stores its reason and evidence IDs. No vector retrieval.
- **Update 2026-12-27** ATT&CK notes and the GRC tier on every case, AI brief with checked citations, local notes when the AI fails. BM25, no vector search. [Evidence](../evidence/live/T-0021/20261227/README.md).
- **Do:** [x] every live alert stores the XAI record (features vs baseline, evidence IDs, score, uncertainty) [x] brief uses ATT&CK notes + asset tier [x] fallback template on LLM failure.
- **Done when:** no live alert exists without an explanation; one brief screenshot per scenario.

### T-0022 · Driver interface + FortiGate block driver
- **Status:** 🟨 · **Owner:** Ahmed · **Req:** M07-01 · **Ref:** TDR 5.7 · **Old card:** T-0015
- **Execution** Implemented `FortiGateBlock` REST adapter. Firmware, group membership operations, probe proof and rollback unverified. No live execution surface.
- **Do:**
  - [ ] Interface `precheck / apply / readback / rollback` with timeouts and an action ledger.
  - [ ] FortiGate driver: create `blue-<incident>` /32, add to `BLUE-QUARANTINE`, read back, remove on rollback.
  - [ ] Keep fixture mode dry-run.
- **Done when:** block + rollback on LIN02 IP with receipts and probe proof.

### T-0023 · Second-firewall block driver
- **Status:** 🟨 · **Owner:** Ahmed · **Req:** M07-01 (same intent on 2 vendors) · **Ref:** TDR 5.7
- **Execution** Added `OPNsenseBlock` with same block_ip intent. Verify alias type, response shape and state persistence on installed version.
- **Update 2026-12-26** The OPNsense half ran live with read-back, two probes and rollback. The FortiGate half has no credentials. [Evidence](../evidence/live/T-0027/20261226/README.md).
- **Do:** [ ] OPNsense alias add/remove via API [ ] same `block_ip` intent, no detection code change.
- **Done when:** one intent executed on both vendors (old T-0015 acceptance).

### T-0024 · Proxmox isolate driver
- **Status:** 🟨 · **Owner:** Ahmed · **Req:** M07-01 · **Ref:** TDR 5.7
- **Execution** Added `ProxmoxIsolate` with name, single-NIC and config digest checks. PVE role, token ACL and permission refusal pending.
- **Update 2026-12-27** Not connected. The lab would need a route and a token to the hypervisor that also runs other systems. LIN02 is isolated with nftables instead (T-0026).
- **Do:** [ ] user `blue-soar@pve`, role `VM.Audit` + `VM.Config.Network` only on LIN01/LIN02/WS01 [ ] set `link_down=1` on the VM NIC, read back, restore `link_down=0`.
- **Done when:** isolate + restore on LIN01 proven by probes; DC01 attempt refused by Proxmox permissions.

### T-0025 · AD disable-user driver
- **Status:** ✅ · **Owner:** Ziad · **Req:** M07-01 · **Ref:** TDR 5.7
- **Execution** Added TLS WinRM OU, account and GUID checks. `labuser01`–`labuser20` naming is an assumption. AD delegation and approved login tests pending.
- **Update 2026-12-27** Built over LDAPS, not WinRM. labuser07 and labuser16 were disabled after approval, a real log-on failed with 1331 and worked again after the rollback. [Evidence](../evidence/live/T-0027/20261227/README.md).
- **Do:** [x] disable and enable limited to `Lab-TestUsers`, over LDAPS [x] readback of the account flags.
- **Done when:** a test user is disabled after approval, logon fails, then re-enabled and logon works.

### T-0026 · Linux nftables isolate driver
- **Status:** ✅ · **Owner:** Youssef · **Req:** M07-01 · **Ref:** TDR 5.7
- **Execution** Added strict-host-key SSH adapter and root-owned nft helper with failsafe. Assumes 60 seconds. No remote installation, service account or probe evidence.
- **Update 2026-12-27** LIN02 was isolated and restored twice, proven by the probes and by its own log. [Evidence](../evidence/live/T-0027/20261227/README.md).
- **Do:** [x] same `blue_isolate` table over SSH as `svc-blue` [x] readback with `nft list table`.
- **Done when:** LIN02 isolate + restore proven by probes.

### T-0027 · Policy wiring, protected list, independent probes
- **Status:** ✅ · **Owner:** Youssef · **Req:** M07-02, M07-03 · **Ref:** TDR ADR-3, 5.7 · **Old card:** T-0014
- **Execution** Extended protected roles and added supervised verification with independent probe callback and immediate rollback. No active dispatch, durable TTL worker, AD login probe or independent probe hosts.
- **Update 2026-12-26** Request, second-person approval, signed token, separate worker, two independent probes, timed rollback and replay refusal ran live on LIN01. Automatic action for tier 3 and 4 stays off until a live threshold is validated. [Evidence](../evidence/live/T-0027/20261226/README.md).
- **Update 2026-12-26** A live request to block DC01 was refused by policy, with no approval and no driver call. [Evidence](../evidence/live/T-0027/20261226/README.md).
- **Update 2026-12-27** Blocks on tier 3 run by themselves for rules with a measured precision of 0.90 or more. The probes run on LIN01, LIN02 and the SOC, there is no Red agent. [Evidence](../evidence/live/T-0027/20261227/README.md).
- **Do:**
  - [x] Add `opnsense`, `proxmox` to the protected roles.
  - [x] Connect real drivers behind `policy.decide()`.
  - [x] Probes on the target (should fail) and on a control host or account (should pass).
  - [ ] The same probe from the red-agent, when the Red team has one.
  - [x] Test each tier below, at and above threshold, timeout and failed readback (local tests only).
- **Done when:** protected target → zero driver calls; Tier 1–2 waits for approval; Tier 3–4 auto block verified and rolled back.

### T-0028 · Virtual patch validation + KPI export
- **Status:** 🟨 · **Owner:** Youssef · **Req:** M07-04, M01-05 · **Ref:** TDR 5.8 · **Old card:** T-0016
- **Execution** Added explicit TLS `grc_delivery.py` for existing API-04 outbox. Live reassessment, incident assembly and delivery pending. Never replayed a PoC.
- **Update 2026-12-26** The live containment sent MTTD, MTTC and MTTR to GRC in two revisions (contained, restored). No Red proof has been re-run.
- **Do:** [ ] re-run Red's verified PoC after the block; link result to the finding [ ] compute mttd/mttc/mttr (null if missing) [ ] send API-04 via outbox.
- **Done when:** GRC stores exactly one incident revision with the KPIs.

## Phase 7 — Data

### T-0019 · Collect labeled lab dataset
- **Status:** ✅ · **Owner:** Youssef · **Req:** M06-02, M06-05 · **Ref:** TDR 5.6
- **Execution** `evaluate_lab.py` checks manifest IDs, tags, minute boundaries and split isolation. Zero witnessed labeled runs supplied.
- **Update 2026-12-26** 228 planned runs, 276 windows, 25,429 records. Blue self-tests, not Red Team runs. [Counts](../evidence/live/T-0019/20261226/README.md).
- **Do:** [x] benign baseline runs (logons, DNS of a busy page, maintenance cron) [x] malicious runs for S1–S3 [x] label 60 s windows; ground truth stored separately [x] split by whole run: train / validation / held-out.
- **Done when:** class counts per platform recorded.

### T-0020 · Retrain ML, confusion matrix, threshold
- **Status:** ✅ · **Owner:** Ziad / Youssef · **Req:** M06-02, M06-05 · **Ref:** TDR 5.6 · **Old cards:** T-0011, T-0013
- **Execution** Added balanced training guard, seed 411, validation sweep and held-out evaluation (`evaluate_lab.py`). No metrics or response threshold without T-0019.
- **Update 2026-12-26** Rules or model on 84 held-out windows: precision 0.967, recall 0.690, one false alarm. [Table and plot](../evidence/live/T-0020/20261226/README.md).
- **Do:** [x] retrain on lab data, record seed and versions [x] rules vs ML vs combined [x] sweep ≥3 thresholds, choose within FP budget, freeze [x] TP/TN/FP/FN, precision, recall, F1, accuracy, FPR on held-out.
- **Done when:** metrics table and threshold plot ready for the report body.

## Phase 8 — Integration

### T-0029 · Witnessed API exchange with Red and GRC
- **Status:** 🟨 · **Owner:** All · **Req:** M01-02..05 · **Ref:** TDR 5.8 · **Old card:** T-0017
- **Execution** API-03 now requires tag and target evidence joins in lab mode. API-01 and API-04 require peer URLs and credentials. API-02 transport agreement and witnessed receipts missing.
- **Update 2026-12-26** API-01 and API-04 ran live between blue-soc and GRC. API-03 ran with fixtures. The Red team has not taken part yet.
- **Do:** [ ] API-01 from GRC VM [ ] API-02 tags from red-agent [ ] API-03 finding (JSON + SARIF) [ ] API-04 to GRC [ ] repeat → 200, conflict → 409, invalid → 422.
- **Done when:** receipts from both peers saved.

## Phase 9 — Live validation

Each scenario follows WF Phase 7 (snapshot → tag → attack + benign control → alert → policy → driver → probes → rollback → API-04 → evidence).

### T-0030 · Scenario S1 — network DNS tunneling (T1071.004)
- **Status:** 🟨 · **Owner:** All · **Req:** B§2.4 · **Ref:** PRD §8, WF Phase 7 · **Old card:** T-0018
- **Execution** M05-01, M06-01, M07-01, B§2.4. Missing LIN02, both feeds, DNS control, validated threshold and probes. No S1 run.
- **Update 2026-12-26** Self-test from LIN01 to the lab resolver: alert, human approval, block on OPNsense, two probes, rollback and both GRC revisions. Ordinary DNS stayed quiet. [Evidence](../evidence/live/T-0030/20261226/README.md). Open: a Red attack, the FortiGate leg and automatic blocking.
- **Do:** [ ] DNS tunnel from LIN02 to a red-controlled DNS server in VLAN 50 [ ] R-NET-1 + DNS entropy alert from FortiGate + OPNsense [ ] auto `block_ip` (Tier 4) on FortiGate, then on OPNsense [x] normal DNS as control.
- **Done when:** full evidence set saved.

### T-0031 · Scenario S2 — Windows/AD password spray (T1110.003)
- **Status:** 🟨 · **Owner:** All · **Old card:** T-0018
- **Execution** M05-02, M06-01, M07-02, B§2.4. No DC01, verified Red event stream, login control, approval or AD recovery evidence.
- **Update 2026-12-26** Blue ran the spray itself from WS01, with mistyped logons as control. One R-WIN-1 case opened. The Red team run, the approval to disable the user and the recovery are still open. [Evidence](../evidence/live/T-0018/20261226/README.md).
- **Do:** [ ] spray from red-agent against DC01 with test users [ ] R-WIN-1 alert [ ] approval → `disable_user` + `block_ip` red source [ ] mistyped logins as control.
- **Done when:** full evidence set saved.

### T-0032 · Scenario S3 — Linux cron + sudo (T1053.003 / T1548.003)
- **Status:** 🟨 · **Owner:** All · **Old card:** T-0018
- **Execution** M05-03, M06-01, M07-02, B§2.4. No LIN01 audit records, maintenance baseline, approval or NIC recovery evidence.
- **Update 2026-12-26** Blue ran the cron and sudoers steps itself on LIN02, with harmless root commands as control. R-LIN-1 and R-LIN-2 opened one case each. The Red team run and the host isolation are still open. [Evidence](../evidence/live/T-0018/20261226/README.md).
- **Do:** [ ] cron job + sudo abuse on LIN01 [ ] R-LIN-1/2 alert [ ] approval → Proxmox `isolate_host` [ ] maintenance cron as control.
- **Done when:** full evidence set saved.

### T-0033 · Failure, drift and unseen-variant tests
- **Status:** 🟨 · **Owner:** Ziad · **Req:** E02-01, Bonus§4 · **Old cards:** T-0018, T-0020
- **Execution** `tests/test_lab_mode.py` passes delayed, duplicate, conflict, malformed, reversed, expired and uncertainty checks locally. Missing feeds shown in lab UI. No witnessed drift or GRC outage.
- **Do:** [ ] modified S1 (timing/encoding) → must hold, no auto-containment [ ] duplicate, delayed, malformed, out-of-order events [ ] GRC API outage → outbox retries [ ] one feed disconnected → degraded visibility.
- **Done when:** each case has expected vs actual recorded.

### T-0034 · Endpoint overhead measurement
- **Status:** 🟨 · **Owner:** Youssef · **Req:** M05-02, NFR-8
- **Execution** Added `measure.ps1 -Phase before` and `sh measure.sh before`, repeat with `after`. No WS01 or LIN01 samples, ingest latency or drop totals collected.
- **Update 2026-12-26** WS01 was measured three times. Sysmon and the collector used 1.4 to 3.5 % CPU and under 100 MB. LIN01 was not measured. [Evidence](../evidence/live/T-0034/20261226/README.md).
- **Do:** [ ] CPU/RAM on WS01 and LIN01 with and without collectors, same workload [ ] dropped records and ingest latency.
- **Done when:** numbers table saved.

## Phase 10 — Optional

### T-0035 · Optional n8n alert/approval glue
- **Status:** ⬜ · **Owner:** Ahmed · **Ref:** WF Phase 9, POLICY
- **Execution** POLICY. Optional integration deferred. No approved notification destination or live approval URL.
- **Do:** [ ] notification + approval link only [ ] commit workflow JSON in `workflows/`.
- **Done when:** JSON committed and explained; no detection logic inside n8n.

## Phase 11 — Delivery

### T-0036 · Technical report (8–10 pages)
- **Status:** ⛔ · **Owner:** All · **Ref:** PRD §10, `B§7A` · **Old card:** T-0019
- **Execution** B§7A. No witnessed topology, metrics, screenshots or workload results. Historical fixture report excluded.
- **Do:** [ ] update with live topology, ADR-1..4, live confusion matrix, scenario results, KPIs, screenshots, setup guide, division of work, AI disclosure.

### T-0037 · Narrated demo video (3–5 min)
- **Status:** ⛔ · **Owner:** All · **Ref:** `B§7B`
- **Execution** B§7B. Awaiting witnessed S1–S3 and API-04 receipts for narration.
- **Do:** [ ] topology + GRC profiles → S1/S2/S3 live → containment + safety checks → KPI export.

### T-0038 · Presentation and defense rehearsal
- **Status:** 🟨 · **Owner:** All · **Ref:** `B§8`
- **Execution** B§8. Six-minute agenda in RUNBOOK.md. Rehearsal and individual defense pending.
- **Do:** [x] 5–7 min plan (45 s setup, 75 s per scenario, 60 s KPIs, 30 s limits) [ ] every member explains every module.

### T-0039 · Release and repository cleanup
- **Status:** 🟨 · **Owner:** Ahmed · **Ref:** `B§7C`, `CONTRACT §4`
- **Execution** B§7C, CONTRACT §4, NFR-6. Gitleaks found no leaks through 332ae1b (28 commits). Local branch only. No release tag until live gates, report and video exist.
- **Do:** [x] README for Linux + Windows [x] sanitized `.env.example` (add `FGT_TOKEN`, `PVE_TOKEN`, `OPN_KEY`) [x] gitleaks clean (local Git history) [ ] release tag.

### T-0040 · LLM and RAG for GRC
- **Status:** 🟨 · **Owner:** Ahmed · **Ref:** `SRS M08-02, M08-03, M09-02, M10-02, M12-04`, capstone handout CNC 419 Pillar I
- **Do:** [x] hybrid search with local embeddings and pgvector [x] LLM through the broker of blue-soc [x] checks for quotes, citations, numbers and paths [x] a person confirms every result [x] shared token limit and audit trail [ ] run on the live system
- **Done when:** an unseen circular is read, mapped and questioned on the server, a planted instruction has no effect, and the retrieval is measured.
