#!/bin/bash
set -euo pipefail
nic=${1:?Specify a dedicated unused physical NIC}
[[ $EUID == 0 && $nic =~ ^[a-zA-Z0-9_-]+$ && -e /sys/class/net/$nic/device ]]
[[ ! -e /sys/class/net/$nic/master && ! -e /sys/class/net/vmbr1 ]]
[[ -f /etc/network/interfaces && ! -e /etc/network/interfaces.new ]]
command -v ifreload >/dev/null
if grep -rwE "vmbr1|$nic" /etc/network/interfaces /etc/network/interfaces.d 2>/dev/null ||
   [[ -n $(ip -o addr show dev "$nic") || -n $(ip route show dev "$nic") ]] ||
   compgen -G "/sys/class/net/$nic/upper_*" >/dev/null; then
    echo "NIC or vmbr1 already referenced. Inspect manually." >&2
    exit 1
fi
backup=/root/interfaces.trident.$(date -u +%Y%m%dT%H%M%SZ)
cp -a /etc/network/interfaces "$backup"
echo "Recovery from local console: cp -a $backup /etc/network/interfaces && ifreload -a"
cat >> /etc/network/interfaces <<EOF

iface $nic inet manual

auto vmbr1
iface vmbr1 inet manual
    bridge-ports $nic
    bridge-stp off
    bridge-fd 0
    bridge-vlan-aware yes
    bridge-vids 20 30 40 50 60
EOF
ifreload -a
ip -br link show vmbr1
bridge vlan show
