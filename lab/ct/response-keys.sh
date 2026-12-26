#!/bin/bash
# From the repo root on the laptop. LIN02 must run. Gives the response worker its SSH key for the isolate helper on LIN02.
# The private key is made on blue-soc and never leaves it.
set -euo pipefail
host="ssh -i $HOME/.ssh/trident_lab root@172.16.1.10"
$host "pct exec 4110 -- bash -s" <<'IN'
set -euo pipefail
d=/opt/trident/ssh
install -d -o trident -g trident -m 700 $d
[[ -f $d/id_ed25519 ]] || ssh-keygen -q -t ed25519 -N '' -C blue-soc-response -f $d/id_ed25519
chown trident:trident $d/id_ed25519*
grep -q '^NFT_SSH=' /opt/trident/response.env || echo NFT_SSH=$d >> /opt/trident/response.env
IN
work=$($host mktemp -d)
tar --owner=0 --group=0 -cf - -C lab blue-isolate blue-isolate.nft -C ct probe-agent.py -C ../lin02 response.sh | $host "tar xf - -C $work; cd $work; sed -i 's/\r\$//' *; pct exec 4110 -- cat /opt/trident/ssh/id_ed25519.pub > soc.pub
base64 -w0 <(tar cf - .) > /tmp/.lin02.b64
{ echo 'd=\$(mktemp -d); base64 -d <<X | tar xf - -C \$d'; cat /tmp/.lin02.b64; echo; echo X; echo 'cd \$d; bash response.sh; cat /etc/ssh/ssh_host_ed25519_key.pub; rm -rf \$d'; } | /root/gx 4115 bash -s | tee $work/out
awk '/^ssh-ed25519/{print \"LIN02 \" \$1 \" \" \$2}' $work/out | pct exec 4110 -- bash -c 'cat > /opt/trident/ssh/known_hosts; chown trident:trident /opt/trident/ssh/known_hosts'
rm -rf $work /tmp/.lin02.b64"
$host "pct exec 4110 -- runuser -u trident -- ssh -F none -oBatchMode=yes -oStrictHostKeyChecking=yes -oHostKeyAlias=LIN02 -oUserKnownHostsFile=/opt/trident/ssh/known_hosts -i /opt/trident/ssh/id_ed25519 svc-blue@10.41.20.42 sudo -n /usr/local/sbin/blue-isolate status"
