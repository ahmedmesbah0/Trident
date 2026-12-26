#!/bin/bash
# From the repo root on the laptop. playbook-e2e.sh tunnel|sudoers|cron|spray|kerberoast|arp|lateral [release] : a harmless control, an attack, then the playbook.
# tunnel   LIN01, 36 ordinary names, then 30 random ones under one parent (T1071.004). A rule blocks LIN01 by itself.
# sudoers  LIN02, harmless root commands, then a new file in sudoers.d (T1548.003). Block by itself, isolation after approval.
# cron     LIN02, the same control, then a cron change (T1053.003). This rule had false alarms, so both actions need approval.
# spray    WS01 against DC01, two mistyped passwords, then one wrong password for six users and a good one (T1110.003). Approval to disable the user.
# kerberoast  WS01, one service ticket twice, then RC4 tickets of three services (T1558.003). Approval to disable the asking user.
# arp      LIN01 tells the firewall that it owns the address of LIN02 (T1557.002). An alert only, no action.
# lateral  WS01, three first log-ons to DC01, then labuser01 goes WS01 to LIN02 to LIN01 over SSH (T1021). An alert only, no action.
# All of them are Blue self-tests with synthetic users and names. DC01, WS01 and LIN02 run after "endpoints.sh start".
set -euo pipefail
host="ssh -i $HOME/.ssh/trident_lab root@172.16.1.10"; kind=${1:?tunnel, sudoers, cron, spray, kerberoast, arp or lateral}
now() { $host 'date -u +%FT%TZ' 2>/dev/null; }
soc() { $host "pct exec 4110 -- bash -c 'set -a; . /opt/trident/config.env; exec /opt/trident/runtime/bin/python3 - $*'" < lab/ct/playbook-e2e.py; }
# During an approved action a real log-on of the disabled account is tried every two seconds. 0 = success, 1331 = account disabled.
watch() { sed "s/'ACCOUNT'/'$1'/" lab/win/logon-watch.ps1 | $host 'cat > /root/.pb-logon.ps1; (GXT=100 /root/psx 4116 /root/.pb-logon.ps1 labuser=LABUSER_PASSWORD > /root/.pb-logon.log 2>&1; rm /root/.pb-logon.ps1) < /dev/null > /dev/null 2>&1 &'; }
case $kind in
tunnel)
    $host 'cat > /root/.dns.py; pct push 4113 /root/.dns.py /root/dns-client.py; rm /root/.dns.py' < lab/dataset/linux.py
    benign=$(now); $host 'pct exec 4113 -- python3 /root/dns-client.py normal > /dev/null; sleep 4'
    attack=$(now); $host 'pct exec 4113 -- bash -c "python3 /root/dns-client.py tunnel > /dev/null; setsid python3 /root/dns-client.py watch < /dev/null > /root/watch.log 2>&1 &"' ;;
sudoers | cron)
    # LIN02 notes every two seconds whether it reaches the firewall (block) and the GRC server (isolation).
    echo 'setsid bash -c "for i in \$(seq 150); do f=0; g=0; ping -c1 -W1 10.41.20.1 >/dev/null && f=1; ping -c1 -W1 10.41.20.30 >/dev/null && g=1; echo \$(date -u +%H:%M:%SZ) \$f\$g; sleep 1; done" > /root/watch.log 2>&1 < /dev/null &' | $host '/root/gx 4115 bash -s'
    benign=$(now); $host '/root/gx 4115 bash -s benign' < lab/lin02/scenario.sh > /dev/null; sleep 8
    attack=$(now); $host "/root/gx 4115 bash -s $kind" < lab/lin02/scenario.sh ;;
spray)
    win() { $host "cat > /root/.pb-$1; GXT=60 /root/psx 4116 /root/.pb-$1 labuser=LABUSER_PASSWORD | tr -d '\r'; rm /root/.pb-$1" < "lab/win/$1"; }
    soc ready
    benign=$(now); win benign.ps1 > /dev/null; sleep 62  # so that the mistyped passwords are not counted as part of the attack
    attack=$(now); win spray.ps1
    watch labuser16 ;;
kerberoast)
    out=$($host 'cat > /root/.pb-k.ps1; GXT=60 /root/psx 4116 /root/.pb-k.ps1 labuser=LABUSER_PASSWORD | tr -d "\r"; rm /root/.pb-k.ps1' < lab/win/kerberoast.ps1 2>/dev/null)
    watch labuser07; echo "$out"; benign=$(sed -n 's/^CONTROL //p' <<< "$out"); attack=$(sed -n 's/^ATTACK //p' <<< "$out") ;;
arp)
    $host 'cat > /root/.arp.py; pct push 4113 /root/.arp.py /root/arp-test.py; rm /root/.arp.py' < lab/ct/arp-test.py
    echo 'setsid ping -i 1 -c 60 10.41.20.1 > /dev/null 2>&1 < /dev/null &' | $host '/root/gx 4115 bash -s'
    benign=$(now); $host 'pct exec 4113 -- python3 /root/arp-test.py replace'; sleep 5
    attack=$(now); $host 'pct exec 4113 -- python3 /root/arp-test.py spoof' ;;
lateral)
    $host 'cat > /root/.lateral.ps1' < lab/win/lateral.ps1
    out=$($host 'bash -s' < lab/ct/lateral-test.sh 2>/dev/null)
    echo "$out"; benign=$(sed -n 's/^CONTROL //p' <<< "$out"); attack=$(sed -n 's/^ATTACK //p' <<< "$out") ;;
*) exit 1 ;;
esac
code=0
soc $kind $benign $attack ${2:-} || code=$?
if [[ $kind == tunnel ]]; then
    $host "pct exec 4113 -- python3 -c 'import json, itertools, time
rows = sorted((json.loads(l) for l in open(\"/root/watch.log\")), key=lambda r: r[\"start\"])
for ok, g in itertools.groupby(rows, lambda r: r[\"code\"] == 0):
    g = list(g); print(\"      lin01 asks files.corp.trident.test:\", len(g), \"answered\" if ok else \"without answer\", \"from\", time.strftime(\"%H:%M:%SZ\", time.gmtime(g[0][\"start\"])))'"
elif [[ $kind == spray || $kind == kerberoast ]]; then
    $host 'for i in $(seq 40); do [[ -s /root/.pb-logon.log ]] && break; sleep 1; done; tr -d "\r" < /root/.pb-logon.log; rm -f /root/.pb-logon.log' 2>/dev/null
elif [[ $kind == sudoers || $kind == cron ]]; then
    echo 'awk '"'"'$2 != last {print "      lin02 reaches", ($2=="11" ? "firewall and GRC" : $2=="01" ? "GRC only" : $2=="00" ? "nothing" : "firewall only"), "from", $1; last=$2}'"'"' /root/watch.log' | $host '/root/gx 4115 bash -s'
fi
exit $code
