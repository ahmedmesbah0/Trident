# TRIDENT deployment and evidence guide

**State on 2026-12-26.** The live lab runs on the server with systemd; see [lab/ct/README](../lab/ct/README.md) for the daily commands — that is the path to follow. Sections below about VLANs, AD, red-agent and FortiGate drivers describe work that has not been done. Use [TASKS](TASKS.md) for each outcome.

> **The `docker compose` / `setup_lab.py` / `smoke_lab.py` blocks below are the original recorded local procedure.** The standalone Docker stack was removed in the repo cleanup; the systemd deployment under `lab/ct/` (`response-deploy.sh`, `grc-deploy.sh`) supersedes it. The command blocks are kept as the record of how the early evidence was produced.

## T-0001–0009 · M01-01, M05-01, M07-01/03, NFR-1/3

1. At the FortiGate console capture `get system status`, `show system interface`, `show router static` and `show firewall policy`. On PVE capture `pveversion -v`, `ip -br link`, `bridge vlan show`, `pvesm status`, `qm list`. Confirm the dedicated trunk by physical inspection. No lab VLAN may bridge to a campus/home uplink. Keep evidence private until redacted.
2. Apply WF 1 only on a dedicated port confirmed by both operators. On PVE use `cp -an /etc/network/interfaces /root/interfaces.pre-trident`, edit with `nano /etc/network/interfaces`, insert the WF stanza with the real NIC, omit the inline comment, then `ifreload -a && bridge vlan show` from local console. Do not change vmbr0. Stop on a mismatch.
3. **Assumption** · existing clean OS templates with VirtIO drivers and no inherited credentials or uplinks. If starting with bare metal, template installation remains blocked on approved media, storage, licensing, boot firmware and host inventory. `lab/create-vms.sh` takes 8 whitespace-separated template ID and unused VM ID pairs in WF 1 order. It clones with the listed VLANs, cores and RAM, leaving guests stopped. After isolation review on PVE run `ISOLATION_REVIEW="$REVIEW_ID" STORAGE="$PVE_STORAGE" bash lab/create-vms.sh /root/approved-pairs`. No automatic deletion or retry after partial creation. Inspect each `qm config "$VMID"` before `qm start "$VMID"`. After setup, `qm snapshot "$VMID" clean-baseline && qm listsnapshot "$VMID"`.
4. WF 2.1, 2.3, 2.4, 2.5 and 3 are vendor configuration references pending firmware and port verification. Require logged final deny, no Internet policy and no NAT between the two perimeter sources. WF 2.2 omits a transit-to-SOC exception for the OPNsense sender alone to UDP 5515. WF 2.1 permits only ping on the SOC gateway. Do not enable HTTPS there to work around WF 2.5. TDR §6 requires a reviewed management path. Likewise, confirm LIN02's actual DNS path before accepting a correlation. A DC forwarder can replace the source IP. S1 requires the same client and destination on both feeds. A blanket bidirectional block on LIN02 could also break the control probe. Confirm the scope and tested service with Red before any block.
5. After physical inspection and policy verification, record the denied probe from red-agent with `curl --connect-timeout 3 --max-time 5 "https://$APPROVED_DENY_TEST_IP/"` and a matching firewall log. A timeout alone proves nothing. T-0002 has an ordering dependency on creation of red-agent. Keep exercises disabled until both physical and logged checks pass. For T-0009 record offsets using the commands on the board. No NTP address is assumed. Check all offsets are under one second.
6. Store each live run in `evidence/live/T-xxxx/<run-id>/`. Include UTC times, reviewer, version output, sanitized configuration, alert, decision, independent before/during/after results, receipts, recovery evidence and screenshots. Keep raw captures and secrets outside Git.

## T-0010–0011 · M05-02/03, M01-01

WF 4.1 requires a new forest only on a clean server. Confirm domain, delegated account, OU, WinRM certificate and Sysmon package first. **Assumption** · English Windows and domain name set in TRIDENT_DOMAIN. On DC01 from elevated PowerShell, after approval of a new lab forest only

```powershell
Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
Install-ADDSForest -DomainName $env:TRIDENT_DOMAIN -InstallDns
# Following the reboot
$base=(Get-ADDomain).DistinguishedName
New-ADOrganizationalUnit -Name Lab-TestUsers -Path $base
1..20 | ForEach-Object {
  $name='labuser{0:D2}' -f $_
  $pw=Read-Host "Unique password for $name" -AsSecureString
  New-ADUser -Name $name -SamAccountName $name -Path "OU=Lab-TestUsers,$base" -AccountPassword $pw -Enabled $true
}
```

Mirror WF 4.1 in domain GPO. For local verification on the English lab images only

```powershell
'Logon','Kerberos Authentication Service','Kerberos Service Ticket Operations' | ForEach-Object { auditpol /set /subcategory:$_ /success:enable /failure:enable }
'Process Creation','User Account Management' | ForEach-Object { auditpol /set /subcategory:$_ /success:enable }
if (!(Test-Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit')) { New-Item 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit' }
New-ItemProperty -Path 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -PropertyType DWord -Force
auditpol /get /category:*
# WS01 only, approved package and configuration
.\Sysmon64.exe -accepteula -i .\sysmonconfig.xml
(Get-Item .\Sysmon64.exe).VersionInfo.FileVersion
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625,4769,4688} -MaxEvents 10
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=1} -MaxEvents 5
```

On Linux use WF 4.2 verbatim for auditd, then the TDR §5.3 optional connect watch after overhead review

```bash
printf '%s\n' '-a always,exit -F arch=b64 -S connect -k netconn' | sudo tee /etc/audit/rules.d/blue-connect.rules
sudo augenrules --load
sudo auditctl -l
sudo ausearch -k cron -i
```

## T-0012–0018 · NFR-2/6/7, M01-02/03/06, M05-01..04, M06-01

Use the README for the base stack. On the workstation, the existing sibling checkout supplied tracked source at 694cbeb. No environment file was imported. Commands used after checkout in PowerShell

```powershell
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements-local.txt -r requirements-live.txt
.venv/Scripts/python setup_lab.py
.venv/Scripts/python -m unittest discover -s tests -v
docker compose -f compose.lab.yaml up -d --build
.venv/Scripts/python smoke_lab.py
```

TLS check on this workstation only, with a short-lived self-signed certificate and storage disabled. The test sends no telemetry. Never reuse the local key on blue-soc.

```powershell
New-Item -ItemType Directory -Force local/tls
& 'C:/Program Files/Git/usr/bin/openssl.exe' req -x509 -newkey rsa:2048 -nodes -days 2 -keyout local/tls/soc.key -out local/tls/soc.crt -subj '/CN=localhost' -addext 'subjectAltName=IP:127.0.0.1'
$env:SOC_IP='127.0.0.1'
$env:SYNTHETIC_LAB='no'
docker compose -f compose.lab.yaml -f compose.ingest.yaml up -d --build --wait
$env:CHECK_TLS='1'
$env:BLUE_CA='local/tls/soc.crt'
$env:INGEST_URL='https://127.0.0.1:18042'
.venv/Scripts/python smoke_lab.py
docker compose -f compose.lab.yaml -f compose.ingest.yaml stop ingest
```

On blue-soc use a lab CA certificate whose SAN includes the confirmed SOC IP. Only after ADR-5 and isolation approval, set SOC_IP to that single interface, never a wildcard. Use host firewall restrictions for the approved endpoints. Leave the console on loopback.

```bash
sudo install -d -m 0750 -o 65532 local/tls
sudo install -m 0400 -o 65532 "$SOC_KEY" local/tls/soc.key
sudo install -m 0444 "$SOC_CERT_CHAIN" local/tls/soc.crt
export SOC_IP SYNTHETIC_LAB=yes
docker compose -f compose.lab.yaml -f compose.ingest.yaml up -d --build --wait
CHECK_TLS=1 BLUE_CA="$CA_FILE" INGEST_URL="https://$SOC_IP:18042" .venv/bin/python smoke_lab.py
# On analyst laptop
ssh -N -L 18041:127.0.0.1:18041 "$SOC_USER@$SOC_IP"
```

Run setup_lab.py on SOC only. Distribute each role's own password privately. Collectors require just collect.py, read_events.ps1, blue/{__init__,events,store,agents,perimeter_live}.py and httpx. Install in an administrator-owned directory. Never distribute .env or BLUE_SECRET.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install httpx==0.29.0
export BLUE_CA="$CA_FILE" BLUE_COLLECTOR_ID="$(hostname -s | tr a-z A-Z)"
read -rs BLUE_COLLECTOR_PASSWORD
export BLUE_COLLECTOR_PASSWORD
.venv/bin/python collect.py --server "https://$SOC_IP:18042" --linux-native --no-windows --limit 500 --interval 60
# Separate SOC terminals, repeat the password prompt for each corresponding ID
BLUE_COLLECTOR_ID=FortiGate .venv/bin/python collect.py --server "https://$SOC_IP:18042" --vendor FortiGate --bind "$SOC_IP" --sender "$FGT_SOC_IP" --port 5514
BLUE_COLLECTOR_ID=OPNsense .venv/bin/python collect.py --server "https://$SOC_IP:18042" --vendor OPNsense --bind "$SOC_IP" --sender "$OPN_TRANSIT_IP" --port 5515
```

```powershell
python -m venv .venv
.venv/Scripts/python -m pip install httpx==0.29.0
$env:BLUE_COLLECTOR_ID=$env:COMPUTERNAME
$env:BLUE_CA=$env:CA_FILE
$env:BLUE_COLLECTOR_PASSWORD=(Get-Credential -UserName $env:COMPUTERNAME -Message 'Collector only').GetNetworkCredential().Password
.venv/Scripts/python collect.py --server "https://$($env:SOC_IP):18042" --limit 500 --interval 60
```

For unattended collection, **assumption** · install the above minimal files and venv in /opt/trident on Linux or C:\Program Files\TRIDENT on Windows. Copy the verified lab CA as ca.crt and the relevant service or task script from lab/. Restrict write permission on the code, interpreter, CA and config to administrators. Stop the foreground collector first. Run on Linux as root after entering the corresponding variables in the same shell

```bash
install -d -m 0700 /etc/trident
umask 077
printf 'BLUE_CA=/opt/trident/ca.crt\nBLUE_COLLECTOR_ID=%s\nBLUE_COLLECTOR_PASSWORD=%s\nINGEST_URL=https://%s:18042\n' "${BLUE_COLLECTOR_ID:?}" "${BLUE_COLLECTOR_PASSWORD:?}" "${SOC_IP:?}" > /etc/trident/collector.env
install -m 0644 blue-collector.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now blue-collector.service
journalctl -u blue-collector.service -n 20
```

From elevated PowerShell on WS01 or DC01 in the protected directory, after the credential prompt above

```powershell
$root='C:\Program Files\TRIDENT'
Set-Location $root
if (!$env:BLUE_COLLECTOR_PASSWORD -or !$env:SOC_IP) { throw 'Missing collector configuration' }
New-Item -ItemType File -Path .\collector.secret -ErrorAction Stop
icacls.exe .\collector.secret /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F'
if ($LASTEXITCODE) { throw 'Collector ACL failed' }
Set-Content .\collector.secret -Encoding ascii -Value $env:BLUE_COLLECTOR_PASSWORD
Set-Content .\ingest.url -Encoding ascii -Value "https://$($env:SOC_IP):18042"
$action=New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -NonInteractive -File "C:\Program Files\TRIDENT\collect-host.ps1"' -WorkingDirectory $root
$settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName TRIDENT-Collector -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -User SYSTEM -Settings $settings
Start-ScheduledTask -TaskName TRIDENT-Collector
Get-ScheduledTaskInfo -TaskName TRIDENT-Collector
```

These service definitions are untested on endpoints. Persistent checkpoints and measurement are outstanding. The current tail poll can skip bursts. The audit parser assumes x86-64 and SYSCALL records. OPNsense expects timestamped EVE or RFC5424 IPv4 filterlog. Retain a real capture before relying on either parser. Dropped UDP deliveries are counted in process output, with no durable queue. The service scans stored events for analysis. Bound the exercise size until load testing.

## T-0019–0021 · M06-01..05, E02-01, OQ-01

Keep training labels in a separate private JSON array. Each entry has `run` matching a stored exercise tag, `platform`, `variant`, `split` from train, validation or held-out, integer `label` 0 or 1, and `event_ids` for one device, source and UTC minute. Each run belongs to one split. Include benign and malicious exercises in each partition. Check complete windows against the source captures. The evaluator rejects duplicated IDs, inconsistent run IDs and imbalanced training. A rule counts in the window in which it completes.

```bash
docker compose -f compose.lab.yaml cp local/windows.json blue:/tmp/windows.json
docker compose -f compose.lab.yaml exec -T blue python evaluate_lab.py /tmp/windows.json > local/evaluation.json
```

The first command chooses model and threshold on validation runs. Run it again with that result as a second argument to score the held-out runs. The planned runs of the live lab, their collection and results are in [lab/dataset](../lab/dataset/README.md).

The Isolation Forest evaluation is offline. The online nearest-neighbor model remains separate. Do not reuse an offline cutoff as a response threshold. `RULE_LIMITS` is a JSON object with validated N and U integers and E entropy cutoff per TDR §5.5. Without values the DNS and spray correlations remain disabled. `ADMIN_AUIDS` is the confirmed comma-separated list of administrative audit IDs. Without it rootcmd classification is suppressed. Linux scheduler detection needs a subsequent different process from the same recorded audit identity. Missing audit identities do not qualify. Maintenance windows still need a benign-control study.

The broker uses [Google's OpenAI compatibility endpoint](https://ai.google.dev/gemini-api/docs/openai) and [OpenRouter chat completions](https://openrouter.ai/docs/api/reference/overview). In the private .env generated by setup_lab.py, add AI_PROVIDER=openrouter or AI_PROVIDER=gemini and both provider keys and model names from .env.example. The Gemini model must be supplied. Missing credentials, timeouts, failed HTTP or malformed citations cause failover. With neither available, the analyst retains the local explanation. Only four aggregate counts leave the live incident page with analyst consent. IDs, ATT&CK notes, host identity, asset tier and response decisions stay local.

During an approved online maintenance window only

```bash
docker compose -f compose.lab.yaml -f compose.ai.yaml up -d --build --no-deps router
# Request a note from a real recorded case in /telemetry, verify provider and [E1].
# Return to offline configuration before isolation review.
docker compose -f compose.lab.yaml up -d --force-recreate --no-deps router
```

Never enable external connectivity during an isolated exercise. No API calls to either AI provider were made in this checkout.

## T-0022–0027 · M07-01..03

Of the five adapters in blue/drivers_live.py only `OPNsenseBlock` is in use, by the approved containment worker (`lab/ct/response-worker.py`). The other four have never run against a real target. Do not treat the old soar.py examples as available. WF 2.5 and TDR §5.7 require firmware validation and a reviewed inventory. The [OPNsense AliasUtil reference](https://docs.opnsense.org/development/api/core/firewall.html) specifies list/add/delete. Confirm returned row shape and alias persistence on the installed version. A FortiGate member readback proves neither policy placement nor session termination.

The following PVE role preparation assumes existing approved VM IDs and a new service account. Run on PVE only after confirming the names with `qm config`. Keep the token output outside terminal recordings.

```bash
pveum user add blue-soar@pve
pveum role add BlueNetwork -privs 'VM.Audit VM.Config.Network'
pveum user token add blue-soar@pve lab --privsep 1
for id in "${LIN01_VMID:?}" "${LIN02_VMID:?}" "${WS01_VMID:?}"; do
  pveum acl modify "/vms/$id" -user blue-soar@pve -role BlueNetwork -propagate 0
  pveum acl modify "/vms/$id" -token 'blue-soar@pve!lab' -role BlueNetwork -propagate 0
done
pveum user token permissions blue-soar@pve lab
```

Only the three named VMs may appear in the grant. No grants on DC01, gateways or management. PVE_TOKEN contains the full token ID and secret joined by an equals sign. FGT_TOKEN is a bearer token. OPN_KEY and OPN_SECRET use basic authentication over TLS. The corresponding URL variables are HTTPS origins. AD_URL is the WinRM HTTPS endpoint. Install the optional WinRM client using `.venv/bin/python -m pip install -r requirements-live.txt`. Keep AD_ACCOUNT and AD_PASSWORD local. OU delegation, trust chain and a separate witnessed login check remain outstanding. The supervised path holds AD operations.

For Linux, T-0011 and WF 4.2 disagree about timer privileges. The proposed helper limits sudo to three fixed verbs. This is a design assumption. Install only after review on a disposable LIN host with console recovery, verified SOC IP and a source-restricted SSH key. No broad systemd-run permission is required.

```bash
sudo apt-get install -y nftables
sudo install -o root -g root -m 0755 lab/blue-isolate /usr/local/sbin/blue-isolate
python3 -c 'import ipaddress,sys,pathlib; print(pathlib.Path("lab/blue-isolate.nft").read_text().replace("10.41.20.20",str(ipaddress.IPv4Address(sys.argv[1]))))' "${SOC_IP:?}" > local/blue.nft
sudo nft -c -f local/blue.nft && sudo install -o root -g root -m 0600 local/blue.nft /etc/blue-isolate.nft
printf '%s\n' 'svc-blue ALL=(root) NOPASSWD: /usr/local/sbin/blue-isolate status, /usr/local/sbin/blue-isolate apply, /usr/local/sbin/blue-isolate release' > local/blue.sudo
sudo visudo -cf local/blue.sudo && sudo install -o root -g root -m 0440 local/blue.sudo /etc/sudoers.d/blue
```

The supervised verification function expects a trusted inventory, a validated threshold, a factory and two independent probe results. Require both probes healthy before action and after rollback. A block requires red failure and control success. Isolation requires both to fail. A failed sensor must return unknown, never false. No live probe transport or crash recovery worker exists. Verification uses immediate rollback. A failed rollback remains in reconcile state. Keep dispatch disconnected until the full safety gate passes.

## T-0028–0033 · Red and GRC handoff, M01-02..05, M07-04, B§2.4, E02-01

| Owner | Interface | Connection and evidence needed |
|---|---|---|
| GRC | API-01 | Blue reads GET /api/v1/assets/profile?asset_id= from GRC_URL. ASSET_MAP is JSON mapping source IP or host name to the authoritative asset ID. Confirm service URL, lab TLS trust, bearer authentication assumption, tier and profile latency. Unresolved identity stays stale. |
| Red | API-02 | Agree run ID, attack stage and UTC boundaries before acquisition. The current adapter forwards paired EXERCISE_RUN_ID and ATTACK_STAGE environment values as X-Exercise-Run-ID and X-Attack-Stage headers. This is collector metadata only. A peer tag join and syslog mapping still need agreement. Never give Red collector credentials. |
| Red | API-03 | POST /api/v1/findings through a reviewed tunnel to loopback using the red role. Validate contracts/finding.json or SARIF 2.1.0 single-result properties. Require verified status and a matching target and run on each evidence ID. The peer still needs to attest the PoC independently. Never execute submitted content. |
| Red and Blue | M07-04 | Agree finding ID, immutable evidence chain, benign control, original start and authorized retest outcome. Retest execution belongs to Red. Record independent pre-action, containment and recovery probes. |
| GRC | API-04 | POST /api/v1/incidents to GRC_URL. Require contracts/incident.json, matching finding, revision and receipt. Missing containment or recovery time stays null. Incident assembly from live cases remains pending. |

With GRC_TOKEN in the private environment and the signed-off contract, run the following from the respective approved hosts. Use sanitized peer-supplied files, never historical fixture payloads.

```bash
# Red via the approved tunnel. curl prompts for the red role password.
curl -u red -i -H 'Content-Type: application/json' --data-binary @finding.json http://127.0.0.1:18041/api/v1/findings
curl -u red -i -H 'Content-Type: application/json' --data-binary @finding.sarif http://127.0.0.1:18041/api/v1/findings
# SOC only, for existing reviewed outbox entries
docker compose -f compose.lab.yaml -f compose.ingest.yaml exec -T ingest python grc_delivery.py
```

Check 201 new, 200 repeat, 409 changed payload under the same ID and 422 invalid. Repeat the one-shot delivery command after the stored retry time. Save both peers' receipts. No scheduler is installed. Do not expose the analyst console to an exercise VLAN.

WF 7 covers the scenario order. T-0030 requires matched DNS and second-vendor flow with normal DNS controls. T-0031 requires witnessed authentication telemetry, a benign mistype control, approval and restoration. T-0032 requires scheduler and privileged execution evidence plus authorized maintenance controls. Only use Red-supplied authorized exercise telemetry. For T-0033 compare duplicate, delayed, corrupted, stale-profile, feed-loss, drift and retry outcomes. An unavailable feed must never permit auto-response.

## T-0034–0039 · M05-02, NFR-8, POLICY, B§7–8, CONTRACT §4

For a fixed workload run `.\measure.ps1 -Phase before` on WS01 and `sh measure.sh before` on LIN01. Repeat with after while collecting. Exclude vmstat's initial since-boot row. Capture input event counts, UTC latency and drops separately. No workstation measurements stand in for those results. Optional n8n is deferred.

Use PRD §10 and the T-0036 checklist to assemble the report after the evidence exists. Record a 3–5 minute narrated walkthrough of the actual console, probes and GRC receipts. The six-minute defense agenda reserves 45 seconds for topology, 75 seconds each for S1, S2 and S3, 60 seconds for held-out results and response times, and 30 seconds for limitations. Require every presenter to explain the safety gate and missing observations.

Local checks on Windows

```powershell
.venv/Scripts/python -m unittest discover -s tests -v
.venv/Scripts/python smoke_lab.py
git diff --check
docker run --rm --network none -v "${PWD}:/repo:ro" zricethezav/gitleaks:latest git /repo --redact --no-banner
```

No tag, push or PR. The checked-in tests use fixtures and mocks under temporary databases. Only local HTTP status checks used the running console. PowerShell AST parsing passed for read_events.ps1, measure.ps1 and lab/collect-host.ps1. Git Bash syntax checks passed for lab/create-vms.sh, lab/blue-isolate and measure.sh. Ruff E9/F/I checks passed for the changed Python files. The FastAPI test client emitted a Starlette deprecation warning for httpx.
