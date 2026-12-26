#!/bin/bash
# From the laptop: endpoints.sh start|stop|status. DC01, WS01 and LIN02 use 7 GB together and do not start with the host.
set -euo pipefail
case ${1:-status} in start|stop|status) ;; *) echo "start, stop or status"; exit 1 ;; esac
ssh -i ~/.ssh/trident_lab root@172.16.1.10 bash -s "${1:-status}" <<'R'
ids="4112 4115 4116"   # the domain controller first
if [[ $1 == start ]]; then
    free=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo)
    (( free > 7168 + 3072 )) || { echo "only $free MB free on the host, not started"; exit 1; }
    for id in $ids; do [[ $(qm status $id) == *running ]] || qm start $id; done
fi
[[ $1 == stop ]] && for id in 4116 4115 4112; do [[ $(qm status $id) == *stopped ]] || qm shutdown $id --timeout 150; done
for id in $ids; do echo "$id $(qm config $id | sed -n 's/^name: //p') $(qm status $id)"; done
R
