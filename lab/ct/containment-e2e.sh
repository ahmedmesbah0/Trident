#!/bin/bash
# Laptop side. containment-e2e.sh [password|tunnel]: a harmless control and then an attack from lin01, with a synthetic user and lab names.
# password: one mistyped password, then six wrong ones in one minute (T1110.001).
# tunnel:   36 ordinary names, then 30 random ones under one parent (T1071.004). lin01 keeps asking for one ordinary name during the block.
# "containment-e2e.sh tunnel console" skips the attack and continues with the one that ran last. The whole run takes about three minutes.
# blue-soc then works through alert, approval, block, independent probes and rollback, and GRC receives both revisions.
set -euo pipefail
host="ssh -i $HOME/.ssh/trident_lab root@172.16.1.10"; kind=${1:-password}
case ${2:-$kind} in
console) ;;  # the attack already ran, do the rest
password) $host 'bash -s' <<'EOF'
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
EOF
;;
tunnel) $host 'cat > /root/.dns.py; pct push 4113 /root/.dns.py /root/dns-client.py; rm /root/.dns.py' < lab/dataset/linux.py
$host 'pct exec 4113 -- bash -s' <<'IN'
next() { while [ "$(date -u +%Y-%m-%dT%H:%M)" = "$1" ]; do sleep 1; done; }
benign=$(date -u +%Y-%m-%dT%H:%M); python3 /root/dns-client.py normal > /dev/null; next "$(date -u +%Y-%m-%dT%H:%M)"
attack=$(date -u +%Y-%m-%dT%H:%M); python3 /root/dns-client.py tunnel > /dev/null; sleep 5
setsid python3 /root/dns-client.py watch < /dev/null > /root/watch.log 2>&1 &
echo "$attack $benign" > /tmp/minutes
IN
;;
*) echo "password or tunnel"; exit 1 ;;
esac
$host 'pct pull 4113 /tmp/minutes /root/.e2e-minutes; pct push 4110 /root/.e2e-minutes /tmp/minutes; rm /root/.e2e-minutes'
$host "pct exec 4110 -- bash -c 'set -a; . /opt/trident/config.env; exec /opt/trident/runtime/bin/python3 - \$(cat /tmp/minutes) $kind'" < lab/ct/containment-e2e.py
[[ $kind == password ]] || $host "pct exec 4113 -- python3 -c 'import json, itertools, time
rows = [json.loads(l) for l in open(\"/root/watch.log\")]
rows.sort(key=lambda r: r[\"start\"])
for ok, g in itertools.groupby(rows, lambda r: r[\"code\"] == 0):
    g = list(g); print(\"      lin01 asks files.corp.trident.test:\", len(g), \"answered\" if ok else \"without answer\", \"from\", time.strftime(\"%H:%M:%SZ\", time.gmtime(g[0][\"start\"])))'"
