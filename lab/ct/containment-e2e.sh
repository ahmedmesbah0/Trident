#!/bin/bash
# Laptop side. One mistyped password as the control, then six wrong passwords in one minute, on lin01 with a synthetic user.
set -euo pipefail
host=root@172.16.1.10
ssh "$host" 'bash -s' <<'EOF'
pct exec 4113 -- bash -s <<'IN'
set -u
id labuser01 >/dev/null 2>&1 || useradd --no-create-home --shell /bin/bash labuser01
minute() { while [ "$(date +%S)" -gt "$1" ]; do sleep 1; done; date -u +%Y-%m-%dT%H:%M; }
try() { echo wrong-password | runuser -u labuser01 -- su root -c true >/dev/null 2>&1; }
benign=$(minute 50); try
sleep 61
attack=$(minute 40); for i in 1 2 3 4 5 6; do try & done; wait; sleep 6
echo "$attack $benign" > /tmp/minutes
IN
pct pull 4113 /tmp/minutes /root/.e2e-minutes; pct push 4110 /root/.e2e-minutes /tmp/minutes; rm /root/.e2e-minutes
EOF
ssh "$host" "pct exec 4110 -- bash -c 'set -a; . /opt/trident/config.env; exec /opt/trident/runtime/bin/python3 - \$(cat /tmp/minutes)'" < lab/ct/containment-e2e.py
