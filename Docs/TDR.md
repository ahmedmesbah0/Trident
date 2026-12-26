# TDR — Technical Design & Requirements: TRIDENT Blue Team (CNC 411)

> **State on 2026-12-26.** OPNsense (VM 4111), blue-soc, LIN01 and GRC run on the server, and the FortiGate 80E sends its logs. The design below is the target. [SRS_COVERAGE](SRS_COVERAGE.md) says what works, what differs and why, and [TASKS](TASKS.md) holds the evidence.

**Course lab revision · user direction** — New Linux CTs only. Existing personal guests are excluded. Historical VM plans below are inactive for this deployment. Initial assumption for T-0003 is two unprivileged Ubuntu 24.04 containers on an internal bridge with no uplink or gateway. LIN01 uses a temporary 10.41.20.41/24 alongside blue-soc 10.41.20.20/24. Windows AD, native OPNsense and physical FortiGate traversal remain uncovered by this topology.

**Status:** Draft v0.1 — 2026-12-18 · Companion to [PRD.md](PRD.md) and [TECHNICAL_WORKFLOW.md](TECHNICAL_WORKFLOW.md)
**Tagging:** same as the PRD. **[ASSUMPTION]** = not in any source; **[VERIFY]** = vendor syntax to check on your exact firmware before use.

---

## 1. Architecture

```text
                    ┌──────────── Proxmox VE (R730xd) ─────────────────────────────┐
                    │                                                              │
 VLAN 50 RED  ──► OPNsense VM ──(VLAN 60 transit)──► FortiGate 80E ◄── trunk ── vmbr1 (VLAN-aware)
 red-agent VM     (fw #2 + Suricata)                 (fw #1, inter-VLAN gateway)    │
                    │                                    │  │  │                    │
                    │                     VLAN 30 CORP-WIN  VLAN 40 CORP-LIN   VLAN 20 SOC
                    │                     DC01, WS01        LIN01, LIN02       blue-soc VM, grc VM
                    │                                                              │
                    │   syslog UDP 5514 (FortiGate) / 5515 (OPNsense) ──► blue-soc VM
                    │   host agents (Win/Linux) ──HTTPS──► blue-soc ingest API
                    └──────────────────────────────────────────────────────────────┘
 VLAN 10 MGMT: Proxmox UI, FortiGate admin. PROTECTED. Never a containment target.
```

Logical pipeline (from `REPO plan/implementation.md`, unchanged):

```text
collectors → raw store → normalizer (M05-04) → rules (M06-01) + ML (M06-02)
          → alert + explanation (M06-03) → RAG brief (M06-04)
          → policy engine (M07-02/03) → intent → driver (M07-01) → independent readback
          → incident + KPIs → outbox → GRC (M01-05)
```

## 2. Lab addressing **[ASSUMPTION — example plan, change to fit your network]**

| VLAN | Name | Subnet | Hosts | Tier / protection |
|---|---|---|---|---|
| 10 | MGMT | 10.41.10.0/24 | Proxmox .10, FortiGate mgmt .1 | PROTECTED |
| 20 | SOC | 10.41.20.0/24 | blue-soc .20, grc .21, FGT .1 | blue-soc = SIEM (PROTECTED), grc PROTECTED |
| 30 | CORP-WIN | 10.41.30.0/24 | DC01 .10, WS01 .31, FGT .1 | DC01 Tier 1 PROTECTED; WS01 Tier 3 |
| 40 | CORP-LIN | 10.41.40.0/24 | LIN01 .41 (Tier 2), LIN02 .42 (Tier 4, disposable), FGT .1 | — |
| 50 | RED | 10.41.50.0/24 | red-agent .50, OPNsense LAN .1 | Red source; only behind OPNsense |
| 60 | TRANSIT | 10.41.60.0/29 | OPNsense WAN .2, FGT .1 | gateways PROTECTED |

Rules: no default route to the Internet from VLANs 20–60 during exercises (`B§6`). Updates only in a separate maintenance window, then snapshot.
Lab-only RFC1918 addresses are already enforced by `collect.py listen()`.

## 3. Components

| Component | Tech | Runs on | Status | Source |
|---|---|---|---|---|
| Blue service + console | Python 3, FastAPI, server-rendered HTML | blue-soc VM, Docker Compose | exists (`blue/`) | `REPO` |
| Store | PostgreSQL 17 (internal Docker network) | blue-soc | exists | `REPO compose.yaml` |
| Perimeter listener | `collect.py --vendor ...` UDP | blue-soc host | exists, needs changes §5.1 | `REPO` |
| ML | scikit-learn Isolation Forest + nearest-neighbor novelty | blue-soc | exists | `REPO TELEMETRY.md` |
| LLM broker | `blue/router.py` → OpenRouter or Gemini (counts only), then local template | blue-soc | exists | `REPO`, `OQ-01` |
| GRC side of the broker | `blue/grc_ai.py`, five fixed tasks over HTTPS with a token, same key and token limit | blue-soc | live | `M08-02`, `OQ-01` |
| GRC retrieval | BM25, bge-small-en-v1.5 (ONNX) and pgvector in `GRC/rag.py` | trident-grc | live | `M08-02` |
| Response lab | Docker endpoint/sender/control + nftables | blue-soc | exists, verified locally | `REPO LIVE.md` |
| Real drivers | OPNsense API, LDAPS/AD, SSH/nftables. FortiGate REST and Proxmox API in code only | blue-soc | live | `M07-01`, `OQ-03` |
| Optional glue | n8n (approvals/alerts only) | blue-soc | optional | `POLICY` |

## 4. Design decisions (ADRs — report needs 3–4, `REPO plan/plans.md`)

### ADR-1 Collection: syslog for network, own agents for hosts
- **Decision:** FortiGate and OPNsense send native syslog (UDP) to blue-soc. Windows and Linux VMs run the team's own lightweight collector (extend `collect.py`) that posts to the Blue ingest API.
- **Why:** keeps parsing code in our repo (graded under `B§7C`, `POLICY`), no vendor lock-in (`B§1`).
- **Alternative:** Wazuh agents (`PROP §3.1` "Wazuh or equivalent"). Allowed; use only if time is short, and still normalize in our code.
- **Risk:** UDP loss and spoofing → isolated VLAN, sender-IP filter (exists), drop counter.

### ADR-2 Rules vs ML
- Rules for known ordered sequences (spray → success, cron change → new process) `M06-01`.
- ML for volume/entropy anomalies (auth burst, DNS entropy) `M06-02`.
- Alert = rule OR ML; **action** needs rule corroboration + validated threshold (`REPO blue/policy.py decide()`).
- Exercise tags are joined after scoring and never enter the feature vector (`DEP-02`).

### ADR-3 Response safety
- First-match decision table (`REPO plan/tests.md`): protected → deny; stale/uncertain → hold; Tier 1–2 or high impact → signed single-use approval; Tier 3–4 reversible + score ≥ threshold → auto, verify, auto-rollback on TTL.
- The score is the measured precision of the rule on the labelled lab runs, (TP + 1) / (TP + FP + 2), in `evaluation-rules.json`. The threshold is 0.90. The anomaly model and the log-on graph never start an action.
- `isolate_host` and `disable_user` are always high impact → always approval.
- Driver ACK is never proof; an independent probe must confirm (`REPO implementation.md` step 5).

### ADR-4 Integration
- REST + JSON Schema, OpenAPI 3.0 frozen in `contracts/` (`DEP-01`).
- Outbox with retry/backoff; dedup on `incident_id + revision`; 409 on conflict.

### ADR-5 Data minimization changes for the live lab **[ASSUMPTION — team decision]**
- Current live path stores only source/code/kind/entropy (no IP/user).
- `M05-04` requires `src_ip, dst_ip, host_id, user, process`, and `block_ip` needs the IP.
- Lab data is synthetic (`SRS A-01`), so store these fields in lab mode, and keep the counts-only rule for anything Blue sends to an external LLM. GRC may send public or synthetic text, see `GRC/Docs/LOCAL_DECISIONS.md`.

## 5. Detailed requirements per module

### 5.1 M05-01 Perimeter collectors

**FortiGate (fw #1)** — native syslog, `format default` (key=value). **[VERIFY]**
Fields to keep: `date, time, tz` or `eventtime` → `timestamp_utc`; `devid` → `device`; `srcip, dstip, srcport, dstport, proto, action, policyid, service`; DNS logs: `qname, qtype`; `logid, type, subtype, level`.

Required code changes in `collect.py firewall()`:
1. Use device time (`eventtime` or `date`+`time`+`tz`) and keep receive time separately (`T-0005`: "preserve vendor, device ID, UTC offset, raw record and receive time").
2. Emit `src_ip`, `dst_ip`, `host_id` (map IP → asset via API-01), `raw_log`.
3. Keep `kind` classification (dns / denied / connection / event) and DNS entropy.
4. Count dropped/malformed datagrams per feed (degraded-visibility signal).

**OPNsense (fw #2)** **[DECISION 2026-12-18, Ahmed]** — remote syslog of `filterlog` (CSV) and Suricata alerts (EVE JSON via syslog). New parser `opnsense()` → same schema.

### 5.2 M05-02 Windows / AD

| Host | Must log | How |
|---|---|---|
| DC01 | 4624, 4625, 4768, 4769 (check TicketEncryptionType 0x17 for Kerberoast), 4771, 4720/4725/4726 | Advanced Audit Policy via GPO: Logon, Kerberos Authentication Service, Kerberos Service Ticket Operations, User Account Management |
| WS01 | 4624/4625, 4688 + command line, Sysmon 1, 3, 11, 12/13, 19–21 | GPO "Include command line in process creation events"; Sysmon with a community config **[VERIFY version]** |

Collector: `read_events.ps1` already exports `source, code, serial, timestamp`. Extend to include `TargetUserName`, `IpAddress`, `ProcessName` for lab mode (ADR-5), and add `--server https://10.41.20.20:<port>` so it posts to blue-soc instead of `127.0.0.1`.

### 5.3 M05-03 Linux

| Signal | Source | Example rule |
|---|---|---|
| sudo / su | `/var/log/auth.log` | — |
| cron persistence T1053.003 | auditd | `-w /etc/crontab -p wa -k cron` · `-w /etc/cron.d/ -p wa -k cron` · `-w /var/spool/cron/ -p wa -k cron` |
| systemd persistence | auditd | `-w /etc/systemd/system/ -p wa -k systemd` |
| sudo abuse T1548.003 | auditd | `-w /etc/sudoers -p wa -k sudoers` · `-a always,exit -F arch=b64 -S execve -F euid=0 -F auid>=1000 -F auid!=unset -k rootcmd` |
| outbound sockets | auditd | `-a always,exit -F arch=b64 -S connect -k netconn` (noisy; measure overhead, `NFR-8`) |

Collector: native mode (journalctl + `ausearch --format raw` or tail `audit.log`) replacing the `wsl.exe` call in `collect.py linux()`.

### 5.4 M05-04 Canonical event

```json
{
  "event_id": "uuid",
  "timestamp_utc": "2026-12-18T15:00:00Z",
  "received_utc": "2026-12-18T15:00:01Z",
  "vendor": "FortiGate | OPNsense | Windows Security | Sysmon | Linux auditd | Linux auth",
  "device": "devid or hostname",
  "src_ip": "10.41.50.50 | null",
  "dst_ip": "10.41.30.10 | null",
  "host_id": "asset_id from API-01 | null",
  "user": "synthetic user | null",
  "process": "path | null",
  "mitre_hint": "T1110.003 | null",
  "raw_log": "original line"
}
```
Exercise tags live in a separate table keyed by `event_id` (`M01-03`).

### 5.5 M06 Detection

| Rule ID | Scenario | Logic (window) | ATT&CK |
|---|---|---|---|
| R-NET-1 | S1 | ≥ N DNS queries with entropy > E to one parent domain in 60 s, AND matching flows on 2nd firewall | T1071.004 |
| R-WIN-1 | S2 | 4625 from one src_ip to ≥ U distinct users in 60 s, then 4624 for one of them within 10 min | T1110.003 |
| R-WIN-2 | self-test | 4769 with encryption 0x17 for ≥ K SPNs from one account in 60 s | T1558.003 |
| R-LIN-1 | S3 | audit key `cron` or `systemd` change, then new process by same auid within 10 min | T1053.003 |
| R-LIN-2 | S3 | sudoers change or `rootcmd` by non-admin auid | T1548.003 |
| R-NET-2 | self-test | the lab firewall sees the hardware address of one IP change more than once in 60 s | T1557.002 |
| G-LAT-1 | self-test | log-on graph: one account takes several new paths between hosts in 10 min, score of 0.80 or more | T1021 |

N, E, U, K are thresholds chosen on validation data, then frozen (`REPO tests.md`).
ML features (numeric only): event count, auth failures, distinct users, denials, DNS entropy (max/mean), process starts, registry/WMI count, sessions — 60 s windows per source (`REPO LIVE.md`).

XAI record (`M06-03`): alert_id, rule matches, feature values vs. baseline, top contributing features, evidence event_ids, score, uncertainty flag, recommended action, model + prompt version.

### 5.6 M06-05 Evaluation

- Dataset: labeled 60 s windows from the Proxmox lab; benign baseline (normal logons, browsing, cron maintenance) + malicious runs for S1–S3. Split by **whole run** into train / validation / held-out. Record class counts per platform.
- Compare rules-only, ML-only, combined; sweep ≥3 thresholds; pick best recall within a stated FP budget (current code uses 5%).
- Formulas: Precision TP/(TP+FP), Recall TP/(TP+FN), F1 2TP/(2TP+FP+FN), Accuracy (TP+TN)/N, FPR FP/(FP+TN).

### 5.7 M07 Drivers

Live: OPNsense block, nftables isolate on LIN02, Active Directory disable. The FortiGate and Proxmox drivers exist in code and are not connected.

Common interface (extends `blue/drivers.py`):

```python
class Driver:
    def precheck(self, target) -> State: ...   # read current state, refuse if not healthy
    def apply(self, intent, target, ttl) -> Receipt: ...
    def readback(self, target) -> State: ...   # independent of apply's response
    def rollback(self, receipt) -> bool: ...
```

| Intent | Driver | Mechanism | Rollback | Impact |
|---|---|---|---|---|
| `block_ip` | FortiGate | REST: create address `blue-<incident>` `/32`, add to address group `BLUE-QUARANTINE` used by a top deny policy **[VERIFY]** | remove from group, delete address | low (auto on Tier 3/4) |
| `block_ip` | FortiGate (alt) | Monitor API ban with expiry: `POST /api/v2/monitor/user/banned/add_users` `{ip_addresses, expiry}` **[VERIFY]** | `.../banned/clear_users` or expiry | low |
| `block_ip` | OPNsense | API: add IP to an alias table referenced by a block rule | remove from alias | low |
| `isolate_host` | Proxmox | API token, `PUT /api2/json/nodes/{node}/qemu/{vmid}/config` with `netN=...,link_down=1` | `link_down=0` | high → approval |
| `isolate_host` | Linux nftables | SSH, dedicated table `blue_isolate` (same as current Docker lab) | delete table | high → approval |
| `disable_user` | AD | LDAPS, one bit of `userAccountControl`, right limited to OU `Lab-TestUsers`. Stops new log-ons, not open sessions | same bit back | high → approval |

Least privilege:
- FortiGate API user: custom admin profile with **address read-write**, **policy read**; trusted host = blue-soc /32 only.
- Proxmox: user `blue-soar@pve`, role with `VM.Audit` + `VM.Config.Network` granted **only** on `/vms/<LIN01>,<LIN02>,<WS01>`; never on DC01, OPNsense, blue-soc, grc.
- AD: service account delegated "disable/enable user" on `Lab-TestUsers` OU only.
- Tokens only in `.env` (ignored) — `NFR-6`.

Protected list (`M07-03`, from `REPO blue/lab.py`): `dc, siem, grc, management, gateway, fortigate, cisco` + add `opnsense`, `proxmox`. Enforced in `policy.decide()` before any driver call.

Verification probes (independent of drivers): from **control** host (e.g., WS01) and from **red-agent**: TCP/ICMP/DNS to target before, during, after. Containment is "verified" only when the red probe fails and the control probe passes (block), or all probes fail (isolate).

### 5.8 Interfaces (frozen contracts in `REPO contracts/openapi.json`)

| API | Direction | Endpoint |
|---|---|---|
| API-01 | GRC → Blue | `GET /api/v1/assets/profile?asset_id=` |
| API-02 | Red → Blue | headers `X-Exercise-Run-ID`, `X-Attack-Stage` (and syslog tags) |
| API-03 | Red → Blue | `POST /api/v1/findings` (JSON or SARIF 2.1.0) |
| API-04 | Blue → GRC | `POST /api/v1/incidents` |
| ingest | agents → Blue | `POST /api/v1/telemetry` (exists, collector role) |

KPIs: `mttd_sec = detected − attack_start`, `mttc_sec = contained − detected`, `mttr_sec = recovered − detected` (`PROP §5`). Missing → null.

## 6. Security of the Blue platform itself

- Console bound to loopback on blue-soc; analysts reach it by SSH tunnel (`ssh -L 18041:127.0.0.1:18041 blue-soc`).
- Ingest API exposed only on the SOC VLAN interface, collector credentials per host.
- FortiGate syslog listener bound to the SOC interface, sender filter = FortiGate SOC IP.
- Proxmox and FortiGate admin only from VLAN 10.
- Snapshots before each exercise; restore after.

## 7. Requirement → design traceability

| Req | Design section | Repo location (existing / planned) |
|---|---|---|
| M05-01 | 5.1 | `collect.py firewall()`, planned `opnsense()` |
| M05-02 | 5.2 | `read_events.ps1`, `blue/windows.py` |
| M05-03 | 5.3 | `collect.py linux()`, `blue/linux.py` |
| M05-04 | 5.4 | `blue/events.py`, `blue/telemetry.py` |
| M06-01 | 5.5 | `blue/rules.py` |
| M06-02 | 5.5 | `blue/baseline.py`, `blue/live.py` |
| M06-03 | 5.5 | `blue/brief.py`, `blue/incidents.py` |
| M06-04 | 5.5 | `blue/brief.py`, `blue/router.py` |
| M06-05 | 5.6 | `blue/evaluation.py`, `evaluate_v2.py` |
| M07-01 | 5.7 | `blue/drivers.py` (+ planned `blue/drivers_fgt.py`, `drivers_pve.py`, ...) |
| M07-02/03 | 4 ADR-3, 5.7 | `blue/policy.py`, `blue/lab.py` |
| M07-04 | 5.7, 5.8 | `blue/export.py`, `blue/findings.py` |
| M01-02..05 | 5.8 | `blue/profiles.py`, `blue/findings.py`, `blue/export.py`, `contracts/` |
| M01-06 | 6 | `blue/web.py`, `blue/console.py` |
| E02-01 | 5.6 | `drift.py`, `evidence/T-0020` |
