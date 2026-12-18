#!/bin/bash
# T-0003. Assumption: *stopped*, preinstalled, clean templates with no extra NICs.
set -euo pipefail
: "${ISOLATION_REVIEW:?record approved review ID}"
: "${STORAGE:?PVE storage supporting snapshots}"
[[ -d /sys/class/net/vmbr1/bridge ]]
[[ $(cat /sys/class/net/vmbr1/bridge/vlan_filtering) == 1 ]]
names=(blue-soc grc DC01 WS01 LIN01 LIN02 OPNsense red-agent)
tags=(20 20 30 30 40 40 60 50)
cores=(4 2 2 2 1 1 2 2)
memory=(8192 4096 4096 4096 2048 2048 2048 4096)
# Input rows in WF order, separated by whitespace: template ID, unused VM ID
mapfile -t rows < "$1"
[[ ${#rows[@]} == 8 ]]
declare -A seen
for row in "${rows[@]}"; do
  read -r src dest extra <<< "$row"
  [[ $src =~ ^[1-9][0-9]{2,8}$ && $dest =~ ^[1-9][0-9]{2,8}$ && -z $extra && ! -v seen[$dest] ]]
  seen[$dest]=1
  cfg=$(qm config "$src")
  grep -qx 'template: 1' <<< "$cfg"
  if grep -Eq '^(net[1-9][0-9]*|hostpci[0-9]+|usb[0-9]+|args):' <<< "$cfg"; then exit 1; fi
  pvesh get /cluster/nextid --vmid "$dest" >/dev/null
done
for i in "${!names[@]}"; do
  read -r src dest <<< "${rows[$i]}"
  qm clone "$src" "$dest" --name "${names[$i]}" --full 1 --storage "$STORAGE"
  qm set "$dest" --onboot 0 --cores "${cores[$i]}" --memory "${memory[$i]}" --net0 "virtio,bridge=vmbr1,tag=${tags[$i]}"
  if [[ $i == 6 ]]; then qm set "$dest" --net1 virtio,bridge=vmbr1,tag=50; fi
  qm config "$dest"
done
# No boot until physical review and isolated guest addressing are complete.
