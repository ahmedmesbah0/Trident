#!/bin/bash
# On blue-soc. soc.sh open|close|status. A second ingest and syslog collector with their own store, for the labelled dataset only.
# The machines keep sending to the same address. While open, records of DC01, WS01, LIN02 and OPNsense are redirected here,
# so the runs open no case on the real SOC, reach no GRC and start no response. FortiGate records are never redirected.
# LIN01 is redirected too: it is the client of the network runs. "close" removes the redirect and the services, and keeps the store.
set -euo pipefail
cd /opt/trident
store=/opt/trident/state/dataset.db
unit() { # name, extra environment, command...
    local name=$1 extra=$2; shift 2
    systemd-run --quiet --unit "$name" --uid trident --gid trident --working-directory /opt/trident -p EnvironmentFile=/opt/trident/config.env \
        -p UMask=0077 -p NoNewPrivileges=yes --setenv PYTHONPATH=/opt/trident/libs --setenv PYTHONDONTWRITEBYTECODE=1 --setenv OPENBLAS_NUM_THREADS=1 \
        -p "UnsetEnvironment=GRC_URL GRC_TOKEN DATABASE_URL" /usr/bin/env $extra /opt/trident/runtime/bin/python3 -u "$@"
}
case ${1:?open, close or status} in
open)
    [[ ! -e $store ]] || { echo "$store exists, move it away first"; exit 1; }
    unit trident-ds-ingest "DATABASE_URL=$store EVENT_KEEP=1000000" -m uvicorn blue.ingest:app --host 10.41.20.20 --port 18052 --ssl-certfile soc.crt --ssl-keyfile soc.key
    unit trident-ds-syslog "SYSLOG_PORT=5515 INGEST_URL=https://10.41.20.20:18052" /opt/trident/syslog_collector.py
    sleep 3; systemctl is-active trident-ds-ingest trident-ds-syslog
    nft -f - <<'N'
table ip trident_dataset {
    chain pre {
        type nat hook prerouting priority dstnat; policy accept;
        ip saddr { 10.41.20.10, 10.41.20.31, 10.41.20.41, 10.41.20.42 } tcp dport 18042 redirect to :18052
        ip saddr 10.41.20.1 udp dport 5514 redirect to :5515
    }
}
N
    ;;
close)
    nft delete table ip trident_dataset 2>/dev/null || true
    systemctl stop trident-ds-syslog trident-ds-ingest 2>/dev/null || true
    ;;
status) ;;
esac
nft list tables; systemctl is-active trident-ingest trident-syslog trident-ds-ingest trident-ds-syslog || true
[[ ! -e $store ]] || runtime/bin/python3 - "$store" <<'P'
import json, sqlite3, sys
c = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
for row in c.execute("select json_extract(value,'$.source'), json_extract(value,'$.device'), count(*), max(json_extract(value,'$.timestamp_utc')) from records where kind='events' group by 1, 2"):
    print(*row)
for kind in ("quarantine", "live_cases"):
    print(kind, c.execute("select count(*) from records where kind=?", (kind,)).fetchone()[0])
contact = c.execute("select value from records where kind='feed_contact' and id='OPNsense'").fetchone()
print("OPNsense collector", json.loads(contact[0]).get("collector") if contact else None)
P
