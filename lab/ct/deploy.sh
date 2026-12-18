#!/bin/bash
set -Eeuo pipefail
trap 'echo "Stopped at deploy.sh line $LINENO. Check CT prerequisites and service logs." >&2' ERR
umask 077
cd "$(dirname "$0")"
[[ $EUID == 0 && $(hostname -s) == r730xd ]]
sha256sum -c SHA256SUMS
[[ -d /sys/class/net/vmbr411/bridge ]]
for dev in /sys/class/net/vmbr411/brif/*; do
    case "${dev##*/}" in veth4110i0|veth4113i0) ;; *) echo "Unexpected link: $dev"; exit 1;; esac
done
for id in 4110 4113; do
    if [[ $id = 4110 ]]; then host=blue-soc; ip=10.41.20.20; else host=lin01; ip=10.41.20.41; fi
    cfg=$(pct config "$id")
    grep -qx "hostname: $host" <<< "$cfg"
    grep -qx 'unprivileged: 1' <<< "$cfg"
    [[ $(grep -c '^net[0-9]' <<< "$cfg") = 1 ]]
    grep '^net0:' <<< "$cfg" | grep -q 'bridge=vmbr411,'
    pct exec "$id" -- bash -ec '
        [[ $(hostname -s) = "$1" && -d /run/systemd/system ]]
        ip -4 -o addr show dev eth0 | grep -Fq " $2/24 "
        [[ -z $(ip route show default) && -z $(ip -6 route show default) ]]
        [[ ! -e /opt/trident || -f /opt/trident/.course-lab ]]
        for bin in tar systemctl useradd journalctl su; do command -v "$bin" >/dev/null || { echo "Missing $bin"; exit 1; }; done
        if [[ $1 = blue-soc ]]; then command -v openssl >/dev/null || { echo "Missing openssl"; exit 1; }; fi
    ' _ "$host" "$ip"
    echo "CT $id preflight OK"
done
scratch=$(mktemp -d)
trap 'rm -f "$scratch/soc.crt" "$scratch/agent.env"; rmdir "$scratch"' EXIT
prepare() {
    local id=$1 archive=$2
    pct exec "$id" -- bash -ec 'mkdir -p /opt/trident; touch /opt/trident/.course-lab'
    pct push "$id" "$archive" /opt/trident/bundle.tgz
    pct push "$id" install.sh /opt/trident/install.sh
    pct exec "$id" -- bash -ec 'cd /opt/trident; tar --no-same-owner -xzf bundle.tgz; rm bundle.tgz'
}
prepare 4110 soc.tgz
pct exec 4110 -- bash /opt/trident/install.sh
prepare 4113 agent.tgz
pct pull 4110 /opt/trident/soc.crt "$scratch/soc.crt"
pct pull 4110 /opt/trident/agent.env "$scratch/agent.env"
pct push 4113 "$scratch/soc.crt" /opt/trident/soc.crt --perms 0644
pct push 4113 "$scratch/agent.env" /opt/trident/config.env --perms 0600
pct exec 4113 -- bash /opt/trident/install.sh
verify() {
    pct exec 4110 -- bash -ec 'cd /opt/trident; set -a; source config.env; set +a; umask 077; PYTHONPATH=$PWD/libs runuser -u trident -- runtime/bin/python3 check.py "$@"' _ "$@"
}
before=$(verify)
pct exec 4113 -- su -s /bin/sh nobody -c 'id -un'
verify "$before"
