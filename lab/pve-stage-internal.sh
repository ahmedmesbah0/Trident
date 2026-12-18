#!/bin/bash
# T-0003 preparation only. Scratch bridge, no physical or guest interfaces.
set -euo pipefail
[[ $EUID == 0 ]] || { echo "Run as root on the reviewed PVE node"; exit 1; }
[[ $(hostname -s) == r730xd ]] || { echo "Unexpected node"; exit 1; }
if [[ -e /etc/network/interfaces.new || -e /sys/class/net/vmbr1 ]]; then
    echo "Pending configuration or existing bridge. Stop."
    exit 1
fi
shopt -s nullglob
files=(/etc/network/interfaces /etc/network/interfaces.d/* /etc/pve/qemu-server/*.conf /etc/pve/lxc/*.conf /etc/pve/sdn/*.cfg)
for file in "${files[@]}"; do
    [[ -f $file && -r $file ]] || { echo "Cannot check $file"; exit 1; }
    if grep -qw vmbr1 "$file"; then
        echo "Existing vmbr1 reference in $file. Stop."
        exit 1
    elif [[ $? != 1 ]]; then exit 1; fi
done
ip link add name vmbr1 type bridge vlan_filtering 1 vlan_default_pvid 0
if [[ -e /proc/sys/net/ipv6/conf/vmbr1/disable_ipv6 ]]; then
    sysctl -qw net.ipv6.conf.vmbr1.disable_ipv6=1
fi
ip link set dev vmbr1 up
ip -d link show dev vmbr1
ip -br address show dev vmbr1
bridge link show master vmbr1
ip -4 route show default
echo "Temporary only. No guests or uplinks should be attached."
