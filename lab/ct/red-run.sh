#!/bin/bash
# Run on the workstation, AFTER red-install.sh. Runs the live Red Team agent inside CT 4120
# against the local DVWA target, then copies the report back and (optionally) posts the findings
# to the live GRC exchange with the adapter.
#
# Usage:
#   GROQ_API_KEY=... bash lab/ct/red-run.sh
#   GROQ_API_KEY=... bash lab/ct/red-run.sh --post   # also POST the findings to GRC
#
# The Groq key is read from the environment and passed to the container for this run only;
# it is never written to the repo. --post needs no RED_TOKEN here: the findings are posted
# from inside the GRC CT, which reads RED_TOKEN from the GRC config itself (see below).
set -euo pipefail
cd "$(dirname "$0")/../.."
pve=(ssh -i ~/.ssh/trident_lab root@172.16.1.10)
CT=4120
# The seeded 7-step chain runs with no Groq call, so a missing key is only a warning:
# the live planner (step 7 onward) needs a valid key, the seeded chain does not.
GROQ_API_KEY="${GROQ_API_KEY:-}"
[ -z "$GROQ_API_KEY" ] && echo "note: GROQ_API_KEY not set — the seeded chain still runs; the live planner will stop at the first model call."

stamp=$(date -u +%Y%m%d-%H%M%S)
out="evidence/live/T-0041/$stamp"
mkdir -p "$out"

# Where DVWA's access log ends now, so that Blue gets the lines of this run only.
before=$("${pve[@]}" "pct exec $CT -- docker exec dvwa sh -c 'wc -l < /var/log/apache2/access.log'" 2>/dev/null)

echo "== running the agent inside CT $CT (target http://127.0.0.1:4280) =="
"${pve[@]}" "pct exec $CT -- env GROQ_API_KEY='$GROQ_API_KEY' PYTHONUNBUFFERED=1 bash -lc '
    cd /opt/red && stdbuf -oL -eL python3 -u main.py http://127.0.0.1:4280 /opt/red/report.json
'" | tee "$out/run.txt"

echo "== pulling the report back to $out =="
"${pve[@]}" "pct exec $CT -- cat /opt/red/report.json" > "$out/report.json"
echo "saved $out/report.json ($(wc -c < "$out/report.json") bytes)"

# Blue reads the web server's own log, never the Red report. CT 4120 cannot reach the SOC network, so the lines go
# through the Proxmox host. Only requests to the DVWA modules are sent: a nuclei scan writes thousands of others.
run_id=$(PYTHONPATH=red python -c 'import json, sys, grc_adapter as g
f = g.build(json.load(open(sys.argv[1], encoding="utf-8")), g.DEFAULT_WEB_ASSET)
print(f[0]["exercise_run_id"] if f else "")' "$out/report.json" | tr -d '\r')
echo "== feeding the web access log of run ${run_id:-(no findings)} to Blue =="
"${pve[@]}" "bash -s $CT $((before + 1)) '$run_id'" <<'RELAY' | tee "$out/blue-feed.txt"
set -euo pipefail
log=$(mktemp); trap 'rm -f "$log"' EXIT
pct exec "$1" -- docker exec dvwa tail -n "+$2" /var/log/apache2/access.log > "$log"
grep '/vulnerabilities/' "$log" | tail -n 300 > "$log.web" || true
echo "attack requests: $(wc -l < "$log.web")"
pct exec 4110 -- bash -c '
    set -a; . /opt/trident/config.env; set +a
    export BLUE_COLLECTOR_ID=WEB01 BLUE_CA=/opt/trident/soc.crt
    [ -n "$1" ] && export EXERCISE_RUN_ID="$1" ATTACK_STAGE=web
    py=/opt/trident/runtime/bin/python3
    export BLUE_COLLECTOR_PASSWORD=$($py -c "import hmac,os;print(hmac.digest(os.environ[\"BLUE_SECRET\"].encode(),b\"WEB01\",\"sha256\").hex()[:24])")
    cd /opt/trident; $py -m blue.webcollector --server https://10.41.20.20:18042/ --access-log - --interval 0
' _ "${3:-}" < "$log.web"
rm -f "$log.web"
echo "sent to Blue"
RELAY

if [[ "${1:-}" == --post ]]; then
    # The GRC exchange listens on the internal 10.41.20.x network, which CT 4120 cannot
    # reach. So we convert and post from inside the GRC CT itself (4114), which is the only
    # place that both reaches the service and holds RED_TOKEN (in /opt/grc/config.env).
    # Nothing secret passes through this workstation.
    GRC_CT=4114
    GRC_URL=https://10.41.20.30:8443
    echo "== converting and posting to the live GRC exchange from CT $GRC_CT =="
    # ship the report we just captured and the adapter into the GRC CT
    cat "$out/report.json" | "${pve[@]}" "cat > /tmp/red_report.json && pct push $GRC_CT /tmp/red_report.json /tmp/red_report.json"
    cat red/grc_adapter.py   | "${pve[@]}" "cat > /tmp/grc_adapter.py && pct push $GRC_CT /tmp/grc_adapter.py /tmp/grc_adapter.py"
    "${pve[@]}" "pct exec $GRC_CT -- bash -lc '
        set -a; . /opt/grc/config.env; set +a   # loads RED_TOKEN for the Bearer header
        python3 /tmp/grc_adapter.py /tmp/red_report.json --post $GRC_URL --token \"\$RED_TOKEN\"
    '" | tee "$out/grc-post.txt"
fi
echo "== done =="
