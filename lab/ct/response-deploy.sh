#!/bin/bash
# From the repo root on the laptop. Pushes Blue code, the collector and the containment worker, the lin01 probe, and the login collector of lin02 when it runs.
set -euo pipefail
host=root@172.16.1.10
push() { # ct files...
    local ct=$1; shift
    tar --owner=0 --group=0 -cf - "$@" | ssh "$host" "pct exec $ct -- bash -c 'rm -rf /opt/trident/response-stage; mkdir -m 700 /opt/trident/response-stage; tar xf - -C /opt/trident/response-stage'"
}
push 4110 blue/*.py blue/*.html blue/*.json evaluation-v2.json evaluation-lab.json evaluation-rules.json -C lab/ct syslog-collector.py response-worker.py dns-probe.py hosts.py &
push 4113 -C lab/ct auth.py probe-agent.py &
wait %1; wait %2
if [[ ${1:-} == --firewall ]]; then
    ssh "$host" "pct exec 4110 -- env PYTHONPATH=/opt/trident/libs /opt/trident/runtime/bin/python3 -" < lab/ct/opn-configure.py
fi
ssh "$host" 'if qm status 4115 | grep -q running; then /root/gx 4115 bash -c "cat > /opt/trident/auth.new && install -m 0644 /opt/trident/auth.new /opt/trident/auth.py && rm /opt/trident/auth.new && systemctl restart trident-auth && sleep 2 && echo lin02 collector \$(systemctl is-active trident-auth)"; fi' < lab/ct/auth.py
for ct in 4113 4110; do tr -d '\r' < lab/ct/response-install.sh | ssh "$host" "pct exec $ct -- bash -s"; done
