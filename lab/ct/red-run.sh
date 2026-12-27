#!/bin/bash
# Run on the workstation, AFTER red-install.sh. Runs the live Red Team agent inside CT 4120
# against the local DVWA target, then copies the report back and (optionally) posts the findings
# to the live GRC exchange with the adapter.
#
# Usage:
#   GROQ_API_KEY=... bash lab/ct/red-run.sh
#   GROQ_API_KEY=... RED_TOKEN=... bash lab/ct/red-run.sh --post   # also POST to GRC
#
# The Groq key is read from the environment and passed to the container for this run only.
# It is never written to the repo.
set -euo pipefail
cd "$(dirname "$0")/../.."
pve=(ssh -i ~/.ssh/trident_lab root@172.16.1.10)
CT=4120
: "${GROQ_API_KEY:?set GROQ_API_KEY in your shell first}"

stamp=$(date -u +%Y%m%d)
out="evidence/live/T-0041/$stamp"
mkdir -p "$out"

echo "== running the agent inside CT $CT (target http://127.0.0.1:4280) =="
"${pve[@]}" "pct exec $CT -- env GROQ_API_KEY='$GROQ_API_KEY' bash -lc '
    cd /opt/red && python3 main.py http://127.0.0.1:4280 /opt/red/report.json
'" | tee "$out/run.txt"

echo "== pulling the report back to $out =="
"${pve[@]}" "pct exec $CT -- cat /opt/red/report.json" > "$out/report.json"
echo "saved $out/report.json ($(wc -c < "$out/report.json") bytes)"

if [[ "${1:-}" == --post ]]; then
    : "${RED_TOKEN:?set RED_TOKEN to post to GRC}"
    echo "== converting and posting to the live GRC exchange =="
    "${pve[@]}" "pct exec $CT -- env RED_TOKEN='$RED_TOKEN' bash -lc '
        cd /opt/red && python3 grc_adapter.py report.json --post https://10.41.20.30:8443 --token \"\$RED_TOKEN\"
    '" | tee "$out/grc-post.txt"
fi
echo "== done =="
