# T-0003 · M01-01 / NFR-1 · partial

Source is the user's Proxmox console transcript. The timestamp comes from the network backup filename. No independent access to the node.

- Ran `bash /root/ct-start.sh`. Network backup /root/interfaces.before-trident-20261218T164452Z. Template ubuntu-24.04-standard_24.04-2_amd64.tar.zst.
- `pct status 4110` and `pct status 4113` both returned running. `pct exec 4110 -- ip -br address` showed eth0 UP 10.41.20.20/24. CT 4113 showed eth0 UP 10.41.20.41/24.
- `pct exec 4110 -- ping -c 4 10.41.20.41` received 4/4, mean 0.114 ms.
- `pct exec 4113 -- ping -c 4 10.41.20.20` interrupted after 3 replies, 3/3 received, mean 0.094 ms.
- Systemd 255 nesting warning at creation and start. No service failure established. Leave nesting disabled pending diagnostics.
- Inter-container connectivity only. No evidence yet of bridge membership, default routes, snapshots, application startup or firewall traversal.
