# lab/ — the lab itself (hosts, deployment, scenarios)

Everything that builds and drives the Proxmox lab. The live deployment and the
daily commands are in [lab/ct/README](ct/README.md); this folder also holds the
host build scripts and the attack/benign scenario scripts.

| Path | What it does |
|---|---|
| [`ct/`](ct/README.md) | Install Blue and GRC as systemd services inside the CTs, run the attack demos end to end, open the consoles over SSH. **Start here.** |
| [`tools/`](tools/README.md) | Standalone host helpers (event read, overhead measurement, per-task verify). |
| [`dataset/`](dataset/README.md) | The planned live runs, their collection and the labelled windows for the confusion matrix. |
| `win/` | Build and drive the Windows hosts (DC01, WS01): unattended install, domain join, Sysmon, auditing, and the benign + attack activity (`spray`, `kerberoast`, `lateral`, `wmi`, `logon-watch`). |
| `lin02/` | Build and drive the second Linux host: cloud-init, auditd rules, the response hook and the scenario script. |
| `pve/` | Small Proxmox host helpers (`gx`/`psx` exec wrappers, the collector password helper). |
| `create-vms.sh`, `pve-bridge.sh`, `ct-start.sh` | Clone the lab VMs/CTs on approved IDs and bring up the isolated bridge. |
| `blue-isolate`, `blue-isolate.nft`, `blue-collector.service` | The nftables isolation helper used by containment, and the collector systemd unit. |
| `collect-host.ps1` | Run the Windows host collector (pairs with `read_events.ps1` at the repo root). |

All hosts use synthetic data on the isolated bridge. Nothing here reads or
changes the production FortiGate; it only receives masked, aggregated logs.
