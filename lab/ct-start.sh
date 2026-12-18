#!/bin/bash
# TRIDENT course lab. Run on the PVE node as root. Never adopt an existing guest.
set -euo pipefail
[[ $EUID == 0 && $(hostname -s) == r730xd ]] || { echo 'Expected root on r730xd'; exit 1; }
br=vmbr411
cfg=/etc/network/interfaces
[[ ! -e /etc/network/interfaces.new && ! -e /sys/class/net/$br ]] || { echo 'Pending network change or bridge exists. Stop.'; exit 1; }
shopt -s nullglob
for file in "$cfg" /etc/network/interfaces.d/* /etc/pve/qemu-server/*.conf /etc/pve/lxc/*.conf /etc/pve/sdn/*.cfg; do
    [[ -f "$file" && -r "$file" ]] || exit 1
    if grep -qw "$br" "$file"; then
        echo "Bridge already referenced by $file. Stop."; exit 1
    elif [[ $? != 1 ]]; then exit 1; fi
done
for id in 4110 4113; do
    pvesh get /cluster/nextid --vmid "$id" >/dev/null
done
pvesm status --storage local-lvm --content rootdir | awk '$1=="local-lvm" && $3=="active" && $6>=20971520 {ok=1} END {exit !ok}' || { echo 'Check local-lvm rootdir capacity (20 GiB minimum)'; exit 1; }
awk '/MemAvailable:/ {exit ($2<4194304)}' /proc/meminfo || { echo 'Less than 4 GiB available'; exit 1; }
template=$(pveam list local | awk '$1 ~ /^local:vztmpl\/ubuntu-24\.04-standard_.*_amd64\.tar\./ {print $1}' | sort -V | tail -1)
if [[ -z $template ]]; then
    pveam update
    name=$(pveam available --section system | awk '$2 ~ /^ubuntu-24\.04-standard_.*_amd64\.tar\./ {print $2}' | sort -V | tail -1)
    [[ -n "$name" ]] || { echo 'Ubuntu 24.04 template unavailable'; exit 1; }
    pveam download local "$name"
    template="local:vztmpl/$name"
fi
backup="/root/interfaces.before-trident-$(date -u +%Y%m%dT%H%M%SZ)"
cp -a "$cfg" "$backup"
echo "Network backup: $backup"
cat >> "$cfg" <<'EOF'

# TRIDENT CT-only internal segment
auto vmbr411
iface vmbr411 inet manual
    bridge-ports none
    bridge-stp off
    bridge-fd 0
    post-up sysctl -qw net.ipv6.conf.vmbr411.disable_ipv6=1
EOF
ifup "$br"
[[ -d /sys/class/net/$br/bridge && -z $(ls /sys/class/net/$br/brif) && -z $(ip -o addr show dev "$br") ]] || { echo 'Unexpected bridge state. Stop.'; exit 1; }
create_ct() {
    local id=$1 name=$2 mem=$3 disk=$4 addr=$5
    pct create "$id" "$template" --hostname "$name" --unprivileged 1 \
        --cores 2 --memory "$mem" --swap 0 --onboot 0 \
        --rootfs "local-lvm:$disk" --net0 "name=eth0,bridge=$br,ip=$addr/24,type=veth"
}
create_ct 4110 blue-soc 2048 12 10.41.20.20
create_ct 4113 lin01 1024 8 10.41.20.41
pct start 4110
pct start 4113
for id in 4110 4113; do
    pct status "$id"
    pct exec "$id" -- ip -br address
done
echo 'No gateway or physical uplink. Wait for guest networking before testing.'
