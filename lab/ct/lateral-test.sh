#!/bin/bash
# On the Proxmox host, with /root/.lateral.ps1 in place. Gives labuser01 a throwaway SSH key on LIN01 and LIN02, runs the scenario on WS01
# and removes the key everywhere, also after an error. The key works from the lab network only.
set -euo pipefail
guest() { if [[ $1 == lin02 ]]; then /root/gx 4115 bash -s; else pct exec 4113 -- bash -s; fi; }
clean() {
    for h in lin01 lin02; do echo 'grep -qs trident-lateral-test /home/labuser01/.ssh/authorized_keys && rm -rf /home/labuser01/.ssh; true' | guest $h || true; done
    rm -f /root/.hop /root/.hop.pub /root/.lateral.ps1
}
trap clean EXIT
rm -f /root/.hop /root/.hop.pub; ssh-keygen -q -t ed25519 -N '' -C trident-lateral-test -f /root/.hop
for h in lin01 lin02; do
    guest $h <<G
set -e
[[ ! -e /home/labuser01/.ssh ]] || { echo "labuser01 already has a .ssh folder on \$(hostname)"; exit 1; }
install -d -o labuser01 -g labuser01 -m 700 /home/labuser01/.ssh
echo 'from="10.41.20.0/24" $(cat /root/.hop.pub)' > /home/labuser01/.ssh/authorized_keys
if [[ $h == lin02 ]]; then echo '$(base64 -w0 /root/.hop)' | base64 -d > /home/labuser01/.ssh/hop; fi
chown labuser01:labuser01 /home/labuser01/.ssh/*; chmod 600 /home/labuser01/.ssh/*
G
done
HOP=$(base64 -w0 /root/.hop) GXT=90 /root/psx 4116 /root/.lateral.ps1 labuser=LABUSER_PASSWORD hop=HOP | tr -d '\r'
