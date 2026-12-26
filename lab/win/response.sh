#!/bin/bash
# From the repo root on the laptop. DC01 must run. Creates the disable right on DC01 and gives its credential to the response worker.
# The password is made on the Proxmox host, kept there with the other lab secrets, and never printed.
set -euo pipefail
host="ssh -i $HOME/.ssh/trident_lab root@172.16.1.10"
$host 'cat > /root/.response-dc.ps1' < lab/win/response-dc.ps1
$host 'bash -s' <<'IN' 2>&1 | grep -v cmatrix
set -euo pipefail; umask 077
env=/root/trident-dc01.env
grep -q '^SOAR_PASSWORD=' $env || echo "SOAR_PASSWORD=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')Aa1" >> $env
GXT=100 /root/psx 4112 /root/.response-dc.ps1 soar=SOAR_PASSWORD labuser=LABUSER_PASSWORD | tr -d '\r' > /root/.dc.out; rm /root/.response-dc.ps1
grep -v -A99 -e '-----BEGIN' /root/.dc.out | sed '/-----BEGIN/,$d'
sed -n '/-----BEGIN/,/-----END/p' /root/.dc.out > /root/.dc.crt
grep -q END /root/.dc.crt
pct push 4110 /root/.dc.crt /opt/trident/dc01.crt --perms 0644
. $env
printf 'AD_HOST=10.41.20.10\nAD_NAME=dc01.trident.lab\nAD_ACCOUNT=svc-blue-soar@trident.lab\nAD_PASSWORD=%s\nAD_CA=/opt/trident/dc01.crt\n' "$SOAR_PASSWORD" |
    pct exec 4110 -- bash -c 'umask 077; grep -v "^AD_" /opt/trident/response.env > /opt/trident/.new; cat >> /opt/trident/.new; mv /opt/trident/.new /opt/trident/response.env; chown root:root /opt/trident/response.env'
rm -f /root/.dc.out /root/.dc.crt
IN
$host "pct exec 4110 -- bash -c 'set -a; . /opt/trident/config.env; . /opt/trident/response.env; cd /opt/trident; PYTHONPATH=/opt/trident:/opt/trident/libs runuser -u trident --preserve-environment -- runtime/bin/python3 -'" <<'P' 2>&1 | grep -v cmatrix
from blue.directory import Directory, may_log_on
d = Directory()
print("labuser16 flags", d.flags("labuser16")[1], "| may log on", may_log_on("labuser16", d.host), "| unknown user", may_log_on("nobody-here", d.host))
P
