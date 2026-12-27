# Lab on Proxmox

For the discussion use [the server rehearsal](../../demo/README.md).
`demo.sh` stages the inputs, `demo-host.sh` coordinates CTs 4120, 4110 and 4114,
and `unit-check.sh` runs the offline suites on CT 4110. Run the scripts sequentially.

## Daily commands, from the repo root on the laptop

| Task | Command |
|---|---|
| Open both consoles | `lab\ct\open-soc.ps1` |
| Install Blue code, collector, containment worker and probe | `bash lab/ct/response-deploy.sh` (add `--firewall` to apply `opn-configure.py`) |
| Install GRC and run its 125 live checks | `bash lab/ct/grc-deploy.sh` (`--check` runs the checks only) |
| Attack, alert, approval, block and rollback on LIN01 | `bash lab/ct/containment-e2e.sh` |
| Seven attacks with a harmless control: alert, playbook, action, rollback | `bash lab/ct/playbook-e2e.sh tunnel` (or `sudoers`, `cron`, `spray`, `kerberoast`, `arp`, `lateral`, add `release` to end signed actions early) |
| Labelled runs for the confusion matrix | [lab/dataset](../dataset/README.md) |
| Start or stop DC01, WS01 and LIN02 | `bash lab/ct/endpoints.sh start` (or `stop`, `status`) |
| Screenshots of both consoles | `python lab/ct/screenshots.py OUT blue` and `... grc`, with the passwords in the environment |

The GRC checks start a second copy of the app on port 8444 with an empty database and remove it afterwards. The live database is not changed. The records from earlier test runs are in the database `grc_archive_20261226` on CT 4114.

## Containment

`trident-response` on blue-soc carries out approved requests. It reads the OPNsense key from `/opt/trident/response.env` (root only). That key can change firewall aliases and nothing else. `trident-probe` on LIN01 answers blue-soc only and shows if LIN01 can reach the firewall. A block lasts 30 to 300 seconds and is always removed.

## Machines

| ID | Name | Address | Role | Sends |
|---|---|---|---|---|
| CT 4110 | blue-soc | 10.41.20.20 | SOC | |
| CT 4114 | trident-grc | 10.41.20.30 | GRC | |
| VM 4111 | opnsense-lab | 10.41.20.1 | Lab firewall | Filter log, DNS queries of LIN01 and LIN02 |
| CT 4113 | lin01 | 10.41.20.41 | Linux container, tier 3 | Logins, su |
| VM 4115 | lin02 | 10.41.20.42 | Ubuntu 24.04, tier 3 | Logins, sudo, auditd |
| VM 4112 | dc01 | 10.41.20.10 | Domain controller of `trident.lab`, Server 2022 Core, tier 1 | Security log, Sysmon |
| VM 4116 | ws01 | 10.41.20.31 | Domain member, Windows 10 Pro, tier 3 | Security log, Sysmon |

DC01, WS01 and LIN02 need 7 GB together and do not start with the host. `endpoints.sh start` refuses when the host is short of memory. All of them sit on vmbr411 only and have no gateway. Windows is installed with Microsoft's public client setup keys and is not activated.

`hosts.py` lists the hosts that Blue knows and writes `ASSET_MAP`, `RESPONSE_TARGETS` and `RULE_LIMITS` into `config.env` on blue-soc. The asset IDs come from `grc/assets.json`.

Administrator, recovery and lab user passwords are in `/root/trident-dc01.env` and `/root/trident-ws01.env` on the Proxmox host, readable by root only.

## Self-tests on the new machines

Copy the script to `/root` on the Proxmox host and run it from there through the guest agent. The helpers are `/root/psx` and `/root/gx` (source in `lab/pve/`). Passwords travel over stdin, never on a command line.

```bash
/root/psx 4116 /root/spray.ps1 labuser=LABUSER_PASSWORD      # Windows, prints the start time
/root/gx 4115 bash -s cron < /root/scenario.sh               # LIN02
```

| Script | What it does | Expected |
|---|---|---|
| `lab/win/spray.ps1` on WS01 | One wrong password for six users, then a correct logon | One R-WIN-1 case |
| `lab/win/benign.ps1` on WS01 | Two users mistype once, then log on | No case |
| `lab/win/activity.ps1` on WS01 | A user starts a program and asks for a service ticket | 4688, 4769 and Sysmon 1 with the user's name |
| `lab/win/wmi.ps1` on WS01 | A harmless WMI subscription, removed at once | Sysmon 19, 20 and 21 |
| `lab/win/overhead.ps1` on WS01 | CPU and memory with and without Sysmon and the collector | Two result lines |
| `lab/lin02/scenario.sh cron`, `systemd` or `sudoers` on LIN02 | A change through sudo that is removed again | One R-LIN-1 case, or R-LIN-2 for sudoers |
| `lab/lin02/scenario.sh benign` or `outbound` on LIN02 | Harmless root commands, or one outbound connection | No case |
| `lab/ct/protected-e2e.py` on blue-soc, after the spray | Asks to block DC01 | Refused by policy |

## Building them again

`lab/lin02/create.sh` and `lab/win/create.sh` run on the Proxmox host and explain their input. Packages, the Ubuntu image and Sysmon were fetched and hash-checked in a temporary container. `lab/win/tools.sh` builds the disc with Sysmon and the collector. Order for Windows: `create.sh dc01`, `setup-dc.ps1`, reboot, `setup-dc.ps1` again, `setup-endpoint.ps1`, then `create.sh ws01`, `join.ps1`, reboot, `setup-endpoint.ps1`. Delete the two setup discs afterwards, they hold the administrator password.

The rest of this page records how the lab was first built.

# First build, two containers · T-0003, T-0012, T-0015

From the project root in Windows PowerShell, transfer only the prepared folder. The archives stay outside Git.

```powershell
scp -r .\local\trident-ct root@172.16.1.10:/root/
```

On r730xd run `bash /root/trident-ct/deploy.sh`. Review deploy.sh and install.sh first. It checks hashes, guest names, unprivileged flags, IPv4 addresses, bridge membership and default routes. It uses the two new lab CTs only. No host network edits, Docker daemon, nesting or external package downloads on PVE. Lab-only synthetic storage is enabled for these CTs. Secrets and a 90-day pinned TLS certificate are generated on blue-soc. The collector receives only its scoped credential and the public certificate. Existing named services are restarted on rerun.

This first deployment uses SQLite in /opt/trident/state and the local lab review console on 127.0.0.1:18041. The HTTPS ingest service listens at 10.41.20.20:18042. LIN01 forwards only subsequent local su PAM session records plus up to one minute on first start. Only use these CTs for synthetic identities. No auditd, external AI, Postgres, device integration or containment is activated. A real run of `su -s /bin/sh nobody -c 'id -un'` on LIN01 must produce a new session ID in SQLite and a visible LIN01 feed before PASS. This check does not verify the full detection requirements.

Diagnostics on PVE

```bash
pct exec 4110 -- journalctl -u trident-web -u trident-ingest -n 25 --no-pager
pct exec 4113 -- journalctl -u trident-auth -n 25 --no-pager
pct exec 4113 -- journalctl -t su -n 5 --no-pager
```

To stop the services without removing evidence

```bash
pct exec 4113 -- systemctl disable --now trident-auth
pct exec 4110 -- systemctl disable --now trident-ingest trident-web
```

## Rebuild from the project root in PowerShell

```powershell
New-Item -ItemType Directory -Force local/ct
docker build -t trident-lab-blue .
docker run --rm -u 0 -v "${PWD}/local/ct:/out" trident-lab-blue sh -ec 'pip install -q uv; uv python install 3.14.11 --install-dir /tmp/p --no-bin; cp -a /tmp/p/cpython-3.14.*-linux-x86_64-gnu /tmp/runtime; tar -C /tmp -czf /out/python.tgz runtime'
docker run --rm --network none -u 0 -v "${PWD}/local/ct:/out" -v "${PWD}/lab/ct:/src:ro" trident-lab-blue sh /src/pack.sh
docker run --rm --network none -u 65532 -v "${PWD}/local/ct:/pkg:ro" -v "${PWD}/lab/ct:/src:ro" ubuntu:24.04 bash /src/offline-check.sh
.\lab\ct\package.ps1
```

Local result on Ubuntu 24.04 with Docker networking disabled and UID 65532: the agent imported TLS and HTTP dependencies, both SOC processes started, the unauthenticated console returned 401 and the ingest-only service returned 404 on /telemetry. The test did not run Proxmox, systemd, journald or the CT TLS exchange.

## GRC exchange CT (4114) · isolated link to blue-soc

GRC runs in its own unprivileged CT `4114` (`trident-grc`, 10.41.20.30) on vmbr411 only: no default route, no second NIC. PostgreSQL 16 and the pinned Python libraries run on Ubuntu's system Python 3.12. Nothing is downloaded on the Proxmox host. The CT is not reachable from outside vmbr411.

1. Build packages in a temporary CT on vmbr0 (delete it afterwards): `pct create 4199 ... --net0 name=eth0,bridge=vmbr0,ip=dhcp`, install `curl python3-venv python3-pip`, push `grc/` sources to `/build/src`, run `lab/ct/grc-build.sh`. It leaves `/build/out/grc.tgz` and `/build/out/debs`.
2. Create CT 4114 on vmbr411, then stream the bundle between CTs without storing it on the host: `pct exec 4199 -- tar -C /build/out -c ... | pct exec 4114 -- tar -x -C /opt/grc`.
3. In 4114: `dpkg -i` the debs, then `bash /opt/grc/grc-install.sh`. It creates the least-privilege DB role, a 90-day certificate whose SAN is 10.41.20.30, and writes only `GRC_URL` and the Blue-scoped token to `blue-share.env`. `RED_TOKEN` and the DB password stay in 4114.
4. Stream the public certificate and `blue-share.env` to blue-soc, then run `lab/ct/grc-link.sh` there. It backs up `config.env`, sets `GRC_URL`, `GRC_TOKEN` and `GRC_CA`, and enables `trident-grc-delivery.timer` (one-shot outbox delivery every minute).

Verified: a new LIN01 event carries `host_id` and `criticality_tier` from GRC, and `grc/tests/native.py` run on blue-soc returned 201 with a receipt in GRC. LIN01 is an explicit lab asset in `grc/assets.json`. Certificate expires after 90 days; regenerate and re-copy it. Debian note: hosts with slow IPv6 should prefer IPv4 (`Acquire::ForceIPv4`, `gai.conf`).

## OPNsense lab firewall (VM 4111) and the AI broker

- VM 4111 `opnsense-lab`: OPNsense 26.7 nano image (SHA256 checked, fetched inside a temporary CT that was then destroyed). LAN `vtnet0` on vmbr411 = 10.41.20.1/24, WAN `vtnet1` on vmbr0 = **static 172.16.1.4/24, gateway 172.16.1.1** (was DHCP; made static so it cannot drift onto another lease). The live Red CT 4120 is static **172.16.1.40** on vmbr0 (it must not reuse .4). Still worth reserving/excluding both .4 and .40 in the FortiGate DHCP pool so no other device is leased them. Default root password replaced; it and the API key live only on blue-soc in `/opt/trident/opnsense-root.txt` and `/opt/trident/opnsense-api.env` (mode 600). Serial console automation: `lab/ct/opn-console.py`.
- `lab/ct/opn-configure.py` (run on blue-soc, idempotent): factory allow-any LAN rules disabled; lab LAN is deny-by-default and logged, except local discovery broadcasts, which are dropped without a log line; only blue-soc may use the firewall's DNS freely and reach `openrouter.ai:443`; LIN01 and LIN02 may ask the firewall for the local zones `corp`, `cdn` and `exfil.trident.test` and get a refusal for any other name, so none of their queries leaves the lab; `BLUE_BLOCK` alias + block rule for approved responses; WAN UDP 514 from 172.16.1.1 (FortiGate) forwarded to blue-soc UDP 5514; OPNsense filterlog and resolver query log sent to blue-soc (RFC 5424). Queries of the firewall itself are dropped by the parser. Verified: example.com, 1.1.1.1 and pypi.org are blocked from blue-soc; lin01 and GRC keep no default route.
- blue-soc: gateway 10.41.20.1. `trident-syslog` (`lab/ct/syslog-collector.py`) parses FortiGate/OPNsense by sender IP, rate-capped, and posts to the ingest API. It keeps only events that touch 10.41.0.0/16 or 172.16.1.4. `trident-router` (`lab/ct/ai-enable.sh`) runs the counts-only broker on 127.0.0.1:18043; key in `/opt/trident/ai.env` (root only), model `nvidia/nemotron-3.5-super-vl:free`, reasoning disabled so the answer fits the 300-token cap.
- Response driver check: `OPNsenseBlock` applied, read back and rolled back a block of 10.41.20.99 with the OPNsense certificate pinned (`OPN_CA=/opt/trident/opnsense.crt`).
- Snapshots: VM 4111 `baseline-trident`, `pre-dns-sensor`, CT 4110 `opnsense-ai`.

## LLM and RAG for GRC

GRC (CT 4114) has no internet. It searches with a local embedding model and asks the broker on blue-soc for text.

1. Make a temporary Ubuntu 24.04 CT 4199 on vmbr0 and run `grc-embed-build.sh` in it. It collects the model, its runtime and pgvector.
2. `bash lab/ct/grc-ai-link.sh model` copies the bundle to CT 4114. Delete CT 4199 afterwards.
3. `bash lab/ct/response-deploy.sh` installs the broker code, then `bash lab/ct/grc-ai-link.sh broker` starts `trident-grc-ai` on 10.41.20.20:18044. Only 10.41.20.30 may connect.
4. `bash lab/ct/grc-deploy.sh`, then `--ai` for the LLM checks.

CT 4114 needs 2.5 GB of memory, because each copy of the app loads the model (about 300 MB) and the checks start two more copies. With 1 GB the machine stopped answering. A free OpenRouter account allows 50 requests a day, and one `--ai` run uses 6.
