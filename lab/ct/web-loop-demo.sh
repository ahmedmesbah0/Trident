#!/usr/bin/env bash
# Red -> Blue web-attack loop, end to end, on the running lab.
#
# Run from Git Bash at the repository root (needs the lab SSH key and host entry):
#   bash lab/ct/web-loop-demo.sh
#
# What it does, all on the Proxmox host over one SSH connection:
#   1. runs a real Red attack with the Red executor against DVWA on CT 4120 (trident-red)
#   2. relays DVWA's real Apache access log to the SOC host CT 4110 (blue-soc)
#   3. runs the Blue web collector once, which posts the attack requests to the ingest feed
#   4. prints the live case Blue opened (R-WEB-1 / T1190) and the block_ip proposal it holds
#      for a second person to approve
#
# It changes nothing on the firewalls and never prints a secret: the WEB01 feed password is
# derived from BLUE_SECRET inside the SOC host and used there only.
set -euo pipefail
cd "$(dirname "$0")/../.."
HOST="${TRIDENT_HOST:-root@172.16.1.10}"
SSH_KEY="${TRIDENT_SSH_KEY:-$HOME/.ssh/trident_lab}"

ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes -i "$SSH_KEY" "$HOST" 'bash -s' <<'REMOTE'
set -euo pipefail

echo "== 1. Red attacks DVWA (real executor, CT 4120) =="
pct exec 4120 -- python3 - <<'PY'
import sys
sys.path.insert(0, "/opt/red")
from executor import Executor
base = "http://127.0.0.1:4280"
ex = Executor()
for a in [{"action": "login", "url": base, "username": "admin", "password": "password"},
          {"action": "sqli", "url": base}, {"action": "xss", "url": base},
          {"action": "csrf", "url": base}, {"action": "cmd", "url": base}]:
    ok, code, out, err = ex._web_probe(a)
    print("   ", a["action"], "-> HTTP", code)
print("   attack done")
PY

echo "== 2. relay DVWA access log to the SOC host (CT 4110) =="
pct exec 4120 -- docker exec dvwa tail -n 200 /var/log/apache2/access.log > /tmp/dvwa-access.log
pct push 4110 /tmp/dvwa-access.log /tmp/dvwa-access.log
echo "   relayed $(wc -l < /tmp/dvwa-access.log) recent lines"

echo "== 3. Blue web collector ships the attack requests to the ingest feed =="
pct exec 4110 -- bash -c '
set -a; . /opt/trident/config.env; set +a
export BLUE_COLLECTOR_ID=WEB01
export BLUE_COLLECTOR_PASSWORD=$(/opt/trident/runtime/bin/python3 -c "import hmac,os;print(hmac.digest(os.environ[\"BLUE_SECRET\"].encode(),b\"WEB01\",\"sha256\").hex()[:24])")
export BLUE_CA=/opt/trident/soc.crt
cd /opt/trident
/opt/trident/runtime/bin/python3 -m blue.webcollector --server https://10.41.20.20:18042/ --access-log /tmp/dvwa-access.log --from-start --interval 0
echo "   collector finished"
'

echo "== 4. what Blue saw and proposes (waiting a moment for the response worker) =="
sleep 6
pct exec 4110 -- bash -c '
set -a; . /opt/trident/config.env; set +a
DBURL=${DATABASE_URL:-/opt/trident/lab.db}
/opt/trident/runtime/bin/python3 - "$DBURL" <<PY
import sqlite3, json, sys
con = sqlite3.connect(sys.argv[1], timeout=20); con.execute("PRAGMA query_only=1")
g = lambda k: [json.loads(v) for (v,) in con.execute("select value from records where kind=?", (k,))]
cases = [c for c in g("live_cases") if c.get("rule") == "R-WEB-1"]
props = [r for r in g("containments") if r.get("rule") == "R-WEB-1" or r.get("technique") == "T1190"]
print("   R-WEB-1 live cases:", len(cases))
for c in cases[-2:]:
    print("     ", c["title"], "| attacker", sorted({e.get("src_ip") for e in c["evidence"]}), "| evidence", c["count"], "| state", c["state"])
print("   containment proposals:", len(props))
for r in props[-2:]:
    print("     ", r.get("intent"), r.get("ip"), "| state:", r.get("state"), "|", str(r.get("policy"))[:70])
PY
'
echo "== done: open the SOC console to approve the block (two-person) =="
REMOTE
