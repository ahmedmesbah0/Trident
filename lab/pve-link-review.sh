#!/bin/bash
# Read-only T-0002..4. No reload, bridge edits, probes or guest changes.
set -eu
pveversion
ip -br link
ip -br -4 address
bridge link show
bridge vlan show
for f in /proc/net/bonding/*; do
    [ -f "$f" ] || continue
    echo "=== $f ==="
    grep -Ei 'bonding mode|system mac|partner mac|slave interface|mii status|aggregator id|permanent hw addr|number of ports' "$f" || true
done
for f in /etc/network/interfaces /etc/network/interfaces.d/*; do
    [ -f "$f" ] || continue
    echo "=== $f ==="
    grep -E '^[[:space:]]*(auto|iface|source|bridge[-_]|bond[-_]|vlan[-_]|ovs_)' "$f" || true
done
if [ -e /etc/network/interfaces.new ]; then echo 'Pending PVE network changes present'; fi
for f in /etc/pve/qemu-server/*.conf /etc/pve/lxc/*.conf; do
    [ -f "$f" ] || continue
    awk -F '[, ]' '/^net[0-9]+:/ {printf "%s %s", FILENAME,$1; for(i=2;i<=NF;i++) if ($i ~ /^(bridge|tag|trunks|link_down)=/) printf " %s",$i; print ""}' "$f"
done
