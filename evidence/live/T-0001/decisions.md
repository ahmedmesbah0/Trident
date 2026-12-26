# T-0001 · M05-01, OQ-01, OQ-03

Decision record only. Ahmed selected OPNsense. The user selected OpenRouter and Google Gemini. Keep inference local during isolated exercises. No external keys supplied to this workspace.

Checked `git ls-remote --heads https://github.com/ahmedmesbah0/hataba.git` and `gh issue list -R ahmedmesbah0/hataba --state all --json number,assignees` on 2026-12-18. Base 694cbeb, no published claude/live-lab-drivers ref or issue assignments found. Owners remain proposed. No confirmed management endpoints. OPNsense console `opnsense-version` still pending. Do not substitute example addresses.

## T-0002 · NFR-1, M07-03

Protect DC01, blue-soc (SIEM), grc, FortiGate, OPNsense, Proxmox, all gateways, the management network and unknown targets. No physical isolation evidence or reviewer yet. Do not enable live response.

## User-supplied console capture · 2026-12-18 · M05-01, NFR-1

FortiGate capture reviewed. It is a production firewall that carries non-lab traffic. Version, ports and settings are kept out of this repo. No device changes or isolation tests.

## Remote cabling constraint · T-0002–0004, NFR-1, M05-01

The existing links are shared with production and stay as they are. No recabling. Do not run the unused-NIC bridge script on this topology. WF Phase 0 still requires a lab-only trunk before exercise traffic.

## Matched console evidence · T-0001–0004 · NFR-1, M01-01, M05-01

Proxmox and FortiGate link state were compared and match. Details are kept out of this repo. Existing services on the host are preserved. No existing bridge is approved for live exercise traffic.

31 GiB RAM reported, 23 GiB available at capture versus 30 GiB suggested guest allocation. local-lvm reported 613471904 KiB available. Check current capacity and guest memory reservations before deployment. No changes made. Optional temporary vmbr1 script creates an empty kernel bridge only, with no PVE persistence or VLAN memberships. It does not meet WF Phase 1.
