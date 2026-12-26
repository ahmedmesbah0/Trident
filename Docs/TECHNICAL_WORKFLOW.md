# Technical Workflow — Blue Team lab on Proxmox + FortiGate

> **State on 2026-12-26.** OPNsense (VM 4111), blue-soc, LIN01 and GRC run on the server, and the FortiGate 80E sends its logs. The design below is the target. [SRS_COVERAGE](SRS_COVERAGE.md) says what works, what differs and why, and [TASKS](TASKS.md) holds the evidence. Commands here for VLANs, AD and red-agent have not been run.

**Status:** Draft v0.1 — 2026-12-18 · See [PRD.md](PRD.md) and [TDR.md](TDR.md)
Addresses, VLAN IDs, VM IDs and interface names are **examples [ASSUMPTION]**. Commands marked **[VERIFY]** depend on your FortiOS / Proxmox / OPNsense version — check before pasting. Run `get system status` on the FortiGate and `pveversion` on Proxmox first and note both versions in the report.

---

## Phase 0 — Safety gate (do before anything) — `B§6`, `CONTRACT §6`

1. Physically separate the lab: the FortiGate port that trunks to Proxmox carries **only** lab VLANs. No lab VLAN is allowed to reach the university/home LAN.
2. On FortiGate, no policy from lab VLANs (20–60) to `wan1`. Add an explicit deny + log policy at the bottom for evidence.
3. Write down: protected assets list (DC01, blue-soc, grc, FortiGate, OPNsense, Proxmox).
4. Record in `evidence/T-0001/`: topology screenshot, policy list, UTC time, reviewer.

## Phase 1 — Proxmox networking

`/etc/network/interfaces` on the Proxmox host **[VERIFY NIC name]**:

```text
auto vmbr1
iface vmbr1 inet manual
    bridge-ports eno2          # NIC cabled to the FortiGate trunk port
    bridge-stp off
    bridge-fd 0
    bridge-vlan-aware yes
    bridge-vids 20 30 40 50 60
```

Apply with `ifreload -a`. Each VM NIC goes on `vmbr1` with a VLAN tag (Proxmox UI → Hardware → Network Device → VLAN Tag).

| VM | OS | vCPU/RAM (suggested) | NIC tag(s) |
|---|---|---|---|
| blue-soc | Ubuntu Server 24.04 LTS | 4 / 8 GB | 20 |
| grc (Youssef) | Ubuntu | 2 / 4 GB | 20 |
| DC01 | Windows Server 2022 (eval) | 2 / 4 GB | 30 |
| WS01 | Windows 10/11 (eval) | 2 / 4 GB | 30 |
| LIN01 | Ubuntu Server | 1 / 2 GB | 40 |
| LIN02 | Ubuntu Server (disposable) | 1 / 2 GB | 40 |
| OPNsense | OPNsense | 2 / 2 GB | net0 tag 60 (WAN), net1 tag 50 (LAN) |
| red-agent (Ziad) | Kali / Ubuntu | 2 / 4 GB | 50 |

VLAN 50 does **not** terminate on the FortiGate. Red traffic always crosses OPNsense first, then FortiGate, so both firewalls log the same attack (needed for S1 "two feeds").

After installing everything: `qm snapshot <vmid> clean-baseline` for every VM.

## Phase 2 — FortiGate configuration **[VERIFY all CLI on your FortiOS]**

> Example design for a spare or virtual FortiGate. It was never applied and holds no setting of the real one, which is a production firewall. The project only receives its logs.

### 2.1 VLAN interfaces

```text
config system interface
    edit "vl20-soc"
        set vdom "root"
        set interface "<TRUNK_PORT>"
        set vlanid 20
        set ip 10.41.20.1 255.255.255.0
        set allowaccess ping
    next
    edit "vl30-win"
        set vdom "root"
        set interface "<TRUNK_PORT>"
        set vlanid 30
        set ip 10.41.30.1 255.255.255.0
        set allowaccess ping
    next
    edit "vl40-lin"
        set vdom "root"
        set interface "<TRUNK_PORT>"
        set vlanid 40
        set ip 10.41.40.1 255.255.255.0
        set allowaccess ping
    next
    edit "vl60-transit"
        set vdom "root"
        set interface "<TRUNK_PORT>"
        set vlanid 60
        set ip 10.41.60.1 255.255.255.248
        set allowaccess ping
    next
end
config router static
    edit 0
        set dst 10.41.50.0 255.255.255.0
        set gateway 10.41.60.2
        set device "vl60-transit"
    next
end
```

### 2.2 Policies with full logging

Every lab policy: `set logtraffic all`. Minimum set:
- RED (via transit) → CORP-WIN / CORP-LIN: allow the services the scenarios need (DNS, SMB/LDAP/Kerberos to DC01, SSH to LIN) — this is the "attack surface".
- CORP → SOC: allow agent → blue-soc ingest port only.
- SOC → CORP: allow blue-soc → WinRM (DC01, 5985/5986) and SSH (LIN) for drivers only.
- Final deny-all with `set logtraffic all`.

### 2.3 DNS visibility for S1 (T1071.004)

Make CORP hosts resolve through a path the FortiGate sees: DC01 DNS forwarder → the FortiGate interface IP, with FortiGate DNS service + DNS filter logging. **[VERIFY]**

```text
config dnsfilter profile
    edit "blue-dns"
        set log-all-domain enable
    next
end
```
Attach `set dnsfilter-profile "blue-dns"` (and `set utm-status enable`) to the CORP → transit/RED policy. DNS filter logs contain `qname`, which the existing parser already reads.

### 2.4 Syslog to blue-soc

```text
config log syslogd setting
    set status enable
    set server "10.41.20.20"
    set mode udp
    set port 5514
    set source-ip 10.41.20.1
    set format default
end
config log syslogd filter
    set severity information
    set forward-traffic enable
    set local-traffic enable
end
```
Test from blue-soc: `sudo tcpdump -ni any udp port 5514 -c 5`.

### 2.5 SOAR objects and API user

```text
config firewall address
    edit "blue-placeholder"
        set subnet 192.0.2.254 255.255.255.255     # TEST-NET, never routed
    next
end
config firewall addrgrp
    edit "BLUE-QUARANTINE"
        set member "blue-placeholder"
    next
end
```
Create two deny policies at the **top**: `BLUE-QUARANTINE → all` and `all → BLUE-QUARANTINE`, both `set logtraffic all`.

```text
config system accprofile
    edit "blue-soar"
        set fwgrp custom
        config fwgrp-permission
            set address read-write
            set policy read
        end
    next
end
config system api-user
    edit "blue-soar"
        set accprofile "blue-soar"
        set vdom "root"
        config trusthost
            edit 1
                set ipv4-trusthost 10.41.20.20 255.255.255.255
            next
        end
    next
end
execute api-user generate-key blue-soar
```
Put the key only in blue-soc `.env` as `FGT_TOKEN=` (never Git). Test:
`curl --fail --silent --show-error -H "Authorization: Bearer $FGT_TOKEN" https://10.41.20.1/api/v2/cmdb/firewall/addrgrp/BLUE-QUARANTINE`

Note: a deny policy may not cut sessions that already exist. The independent probe in Phase 7 decides whether containment worked, not the API reply.

### 2.6 NTP

All VMs and FortiGate use the same NTP source; Windows via the DC (domain hierarchy). Timestamps stored as UTC `Z` (`NFR-3`).

## Phase 3 — Second perimeter source (OPNsense) **[DECISION 2026-12-18, Ahmed]**

1. WAN = 10.41.60.2/29 gw 10.41.60.1; LAN = 10.41.50.1/24 (red).
2. Firewall rules on LAN: allow red → CORP subnets with logging enabled.
3. Enable Suricata (Services → Intrusion Detection) on WAN in IDS mode, with logging.
4. System → Settings → Logging → Remote: target 10.41.20.20 UDP **5515**, applications `filter` + `suricata`.
5. Alias `BLUE_BLOCK` (type Host) + top block rule using it, for the 2nd `block_ip` driver.
6. Create an API key for a dedicated user with access only to the aliases/firewall pages.


## Phase 4 — Endpoints

### 4.1 DC01 / WS01 (Windows)
1. Promote DC01 (domain e.g. `trident.lab` **[ASSUMPTION]**). Create OU `Lab-TestUsers` with 20 synthetic users (`M01-01`).
2. GPO → Advanced Audit Policy: Logon (S/F), Kerberos Authentication Service (S/F), Kerberos Service Ticket Operations (S/F), Process Creation (S), User Account Management (S); enable command line in 4688.
3. Install Sysmon on WS01 with a community config; record the version.
4. Create a SPN on a test service account for the optional Kerberoast scenario.
5. Install Python + the Blue collector (`read_events.ps1` + extended `collect.py --server`) as a scheduled task.
6. Delegate disable/enable on `Lab-TestUsers` to `svc-blue-soar`; enable WinRM on DC01 restricted to blue-soc.

### 4.2 LIN01 / LIN02 (Linux)
```bash
sudo apt install -y auditd
sudo tee /etc/audit/rules.d/blue.rules >/dev/null <<'EOF'
-w /etc/crontab -p wa -k cron
-w /etc/cron.d/ -p wa -k cron
-w /var/spool/cron/ -p wa -k cron
-w /etc/systemd/system/ -p wa -k systemd
-w /etc/sudoers -p wa -k sudoers
-w /etc/sudoers.d/ -p wa -k sudoers
-a always,exit -F arch=b64 -S execve -F euid=0 -F auid>=1000 -F auid!=unset -k rootcmd
EOF
sudo augenrules --load && sudo systemctl restart auditd
```
Install the Blue collector in native-Linux mode (journalctl + audit log). Create `svc-blue` (SSH key from blue-soc only) with sudo limited to `/usr/sbin/nft`, `/usr/bin/systemd-run` and `/usr/bin/systemctl stop blue-isolate-failsafe.timer`, used by the `NftIsolate` driver. Install `netcat-openbsd` on red-agent and WS01/LIN hosts used as probe points.

## Phase 5 — blue-soc VM (the Blue platform)

**Superseded commands in this section.** For the local implementation use [RUNBOOK.md](RUNBOOK.md) and the README. The examples below describe an unavailable branch. Do not merge the fixture stack, send credentials over HTTP or use the old direct mutation examples. TDR §6 management isolation takes precedence until the API path has been reviewed.

```bash
sudo apt install -y docker.io docker-compose-v2 python3-venv git
git clone https://github.com/ahmedmesbah0/hataba && cd hataba
git checkout blue/live-incidents
python3 -m venv .venv && .venv/bin/pip install -r requirements-local.txt
.venv/bin/python setup_lab.py          # writes .env with DB_PASSWORD, BLUE_SECRET
docker compose up -d --build
# live lab: also publish the collector-only ingest port on the SOC address
SOC_IP=10.41.20.20 docker compose -f compose.yaml -f compose.lab.yaml up -d --build
.venv/bin/python smoke.py
.venv/bin/python -m unittest discover -s tests -v
```
(README currently documents Windows paths; on Linux use `.venv/bin/`.)

Listeners (systemd services recommended):
```bash
.venv/bin/python collect.py --vendor FortiGate --bind 10.41.20.20 --sender 10.41.20.1 --port 5514
.venv/bin/python collect.py --vendor OPNsense  --bind 10.41.20.20 --sender 10.41.60.2 --port 5515
```
Host collectors on the VMs (branch `claude/live-lab-drivers`), with `BLUE_COLLECTOR_PASSWORD` set to the collector line printed by `setup_lab.py`:
```bash
# LIN01 / LIN02
python collect.py --server http://10.41.20.20:18042 --linux-native --no-windows --interval 60
# WS01 / DC01 (PowerShell)
python collect.py --server http://10.41.20.20:18042 --interval 60
```

Driver checks (fill the live-lab block in `.env` first, see `.env.example`; `pip install -r requirements-live.txt` for AD):
```bash
.venv/bin/python soar.py check    fortigate 10.41.40.42
.venv/bin/python soar.py apply    fortigate 10.41.40.42 --confirm   # then probe from red-agent + WS01
.venv/bin/python soar.py rollback fortigate 10.41.40.42 --confirm
.venv/bin/python soar.py apply    proxmox  <LIN01 vmid> --confirm
.venv/bin/python soar.py apply    ad       labuser07 --confirm
```
Each run writes a receipt to `local/receipts/`; copy it with the probe output into `evidence/live/T-00xx/`.

Console from your laptop: `ssh -L 18041:127.0.0.1:18041 user@10.41.20.20` → http://127.0.0.1:18041.

## Phase 6 — Code work (ordered)

| # | Task | Req | Old repo card (see TASKS.md for new IDs) |
|---|---|---|---|
| 1 | FortiGate parser: device time, src/dst IP, devid, raw_log, drop counter | M05-01, M05-04 | T-0005 |
| 2 | OPNsense filterlog + Suricata parser | M05-01 | T-0005 |
| 3 | `collect.py --server` + native Linux mode + Windows fields | M05-02/03 | T-0006, T-0007 |
| 4 | Map IP → asset_id via API-01 for host_id and tier | M05-04, M01-02 | T-0004, T-0008 |
| 5 | Rules R-NET-1, R-WIN-1, R-LIN-1/2 on live events | M06-01 | T-0010 |
| 6 | Driver interface + FortiGate driver (address group) | M07-01 | T-0015 |
| 7 | Proxmox `link_down` driver, AD WinRM driver, nftables SSH driver | M07-01 | T-0015 |
| 8 | Wire real drivers into `policy.decide()` + independent probes | M07-02/03 | T-0014, T-0016 |
| 9 | Collect labeled lab dataset, retrain, confusion matrix, threshold sweep | M06-02, M06-05 | T-0011, T-0013 |
| 10 | Witnessed API-01..04 exchange with Red and GRC | M01-02..05 | T-0017 |

## Phase 7 — Scenario runbook (repeat for S1, S2, S3) — `REPO plan/tests.md`

1. Restore snapshots (`qm rollback <vmid> clean-baseline`), reseed DB if needed, note UTC start.
2. Red sets `exercise_run_id`, tags traffic (API-02), launches the attack; records `attack_start`.
3. Run the benign look-alike in parallel (control).
4. Blue: events arrive → rule/ML alert with explanation → brief.
5. Policy: auto (Tier 3/4 block) or approval card for the approver.
6. Driver applies → independent probes: red probe fails, control probe still works.
7. TTL expires or analyst releases → rollback → probes all recover.
8. Incident with mttd/mttc/mttr sent to GRC (API-04); GRC receipt saved.
9. Save to `evidence/T-0018/<run-id>/`: raw samples, alert JSON, approval log, driver receipt, before/after probe output, GRC receipt, screenshots.

| Scenario | Red action (lab only) | Blue detection | Containment |
|---|---|---|---|
| S1 T1071.004 | DNS tunnel client on LIN02 to a red-controlled DNS server in VLAN 50 | R-NET-1 + DNS entropy ML on FortiGate DNS logs + OPNsense flows | `block_ip` LIN02 on FortiGate (Tier 4 → auto), then same intent on OPNsense |
| S2 T1110.003 | Password spray from red-agent against DC01 with `Lab-TestUsers` | R-WIN-1 on 4625 burst → 4624 | approval → `disable_user` on the compromised test account; also `block_ip` red source |
| S3 T1053.003 / T1548.003 | On LIN01: add cron job + sudo abuse via a weak sudoers entry | R-LIN-1/2 on auditd keys | approval → `isolate_host` LIN01 via Proxmox `link_down=1` |

## Phase 8 — Measurement and evidence

- Confusion matrix from held-out labeled windows (M06-05), rules vs ML vs combined, threshold sweep.
- MTTD/MTTC/MTTR per incident, means with sample counts.
- Collector overhead on WS01 and LIN01 (CPU/RAM before/after).
- Drift test (E02-01): modified S1 timing/encoding → must hold, not auto-contain.

## Phase 9 — Optional n8n (POLICY)

Only for: alert → Telegram/email notification, approval button → calls the Blue approval endpoint. Commit the workflow JSON to `workflows/`. Detection, XAI, RAG and policy stay in Python.
