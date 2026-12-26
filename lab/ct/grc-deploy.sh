#!/bin/bash
# Run on the workstation. Stages the GRC files in CT 4114, installs them with rollback, then runs every live check there.
# Usage: bash lab/ct/grc-deploy.sh [--check]   (--check skips the install)
set -euo pipefail
cd "$(dirname "$0")/../.."
pve=(ssh -i ~/.ssh/trident_lab root@172.16.1.10)
if [[ ${1:-} != --check ]]; then
    tar --owner=0 --group=0 -C GRC -c app.py console.py domain.py sarif.py knowledge.py compliance.py resilience.py operations.py ui.html assets.json |
        "${pve[@]}" 'pct exec 4114 -- sh -c "rm -rf /opt/grc/stage; mkdir -p /opt/grc/stage; tar -x -C /opt/grc/stage"'
    "${pve[@]}" 'pct exec 4114 -- bash -s' < lab/ct/grc-update.sh
fi
stage=$(mktemp -d); trap 'rm -rf "$stage"' EXIT
cp lab/ct/grc-*.py GRC/samples/* "$stage/"
tar --owner=0 --group=0 -C "$stage" -c . | "${pve[@]}" 'pct exec 4114 -- sh -c "rm -rf /tmp/grc-check; mkdir -p /tmp/grc-check; tar -x -C /tmp/grc-check"'
"${pve[@]}" 'pct exec 4114 -- bash -s' <<'EOF'
set -a; . /opt/grc/config.env; set +a
export PYTHONPATH=/opt/grc/libs; cd /tmp/grc-check; bad=0
# e2e first: later checks read the finding it posts
for t in "grc-probes.py" "grc-e2e.py" "grc-m08m09.py" "grc-m10m12.py ."; do
    echo "== $t"; python3 $t || bad=1
done
cd /; rm -rf /tmp/grc-check; exit $bad
EOF
