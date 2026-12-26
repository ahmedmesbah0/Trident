#!/bin/bash
# Run on the workstation. Stages the GRC files in CT 4114, installs them with rollback, then runs every live check there
# against a second copy of the app with an empty database.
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
# The checks write dozens of synthetic records, so they get their own empty database and port. The live database is not touched.
export LC_ALL=C.UTF-8
set -a; . /opt/grc/config.env; set +a
export PYTHONPATH=/opt/grc/libs PYTHONDONTWRITEBYTECODE=1 GRC_BASE=https://10.41.20.30:8444 PGDATABASE=grc_check
db() { (cd /tmp; env -u PGHOST -u PGUSER -u PGPASSWORD -u PGDATABASE runuser -u postgres -- "$@"); }
db dropdb --if-exists grc_check 2>/dev/null; db createdb -O grc -E UTF8 -T template0 --locale=C.UTF-8 grc_check || exit 1
cd /opt/grc
runuser -u grc -- python3 -m uvicorn app:app --host 10.41.20.30 --port 8444 --log-level error --ssl-certfile tls/grc.crt --ssl-keyfile tls/grc.key & app=$!
trap 'kill $app; wait $app 2>/dev/null; db dropdb grc_check; rm -rf /tmp/grc-check' EXIT
for _ in $(seq 40); do python3 -c "import ssl,urllib.request as u;u.urlopen('$GRC_BASE/health',context=ssl.create_default_context(cafile='/opt/grc/tls/grc.crt'),timeout=2)" 2>/dev/null && break; sleep 0.5; done
cd /tmp/grc-check; bad=0
# e2e first: later checks read the finding it posts
for t in "grc-e2e.py" "grc-probes.py" "grc-m08m09.py" "grc-m10m12.py ."; do
    echo "== $t"; python3 $t || bad=1
done
exit $bad
EOF
