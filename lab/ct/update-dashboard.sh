#!/bin/bash
# Executed inside blue-soc only. The two services use separate processes.
set -euo pipefail
[[ $(hostname -s) == blue-soc && -f /opt/trident/.course-lab ]]
cd /opt/trident
files=(web.py overview.py overview.html)
stage=$(dirname "$(readlink -f "$0")")
cd "$stage"
sha256sum -c SHA256SUMS
cd /opt/trident
if ! cmp -s "$stage/web.py" blue/web.py; then
    old=$(tr -d '\r' < blue/web.py | sha256sum | cut -d' ' -f1)
    known=" 311b8c3cb217fe23090bf6a7d47d1f5dbaab2b3bf4188b8403188af800efe711 f1f8698c648e662d0579da769a7c2ef9426120d2d2be75add615e7d1c7dc5690 314361614beb595365dc5bc5536a2fb9619f9e7e40eea38744ee714b762f8ff4 "
    if [[ $known != *" $old "* ]]; then
        echo 'Unexpected web.py version, no changes applied.' >&2
        exit 1
    fi
fi
backup=$(mktemp -d /opt/trident/dashboard-backup.XXXXXX)
echo "Previous dashboard saved in $backup"
for f in "${files[@]}"; do
    if [[ -f blue/$f ]]; then cp -p "blue/$f" "$backup/"; fi
done
if [[ -f evaluation-v2.json ]]; then cp -p evaluation-v2.json "$backup/"; fi
restore() {
    echo 'Dashboard verification failed, restoring previous files.' >&2
    for f in "${files[@]}"; do
        if [[ -f $backup/$f ]]; then cp -p "$backup/$f" "blue/$f"; else rm -f "blue/$f"; fi
    done
    if [[ -f $backup/evaluation-v2.json ]]; then cp -p "$backup/evaluation-v2.json" evaluation-v2.json; fi
    systemctl restart trident-web
}
trap restore EXIT
for f in overview.py overview.html web.py; do
    install -m 0644 "$stage/$f" "blue/$f.new"
    mv "blue/$f.new" "blue/$f"
done
install -m 0644 "$stage/evaluation-v2.json" evaluation-v2.json.new
mv evaluation-v2.json.new evaluation-v2.json
set -a
source config.env
set +a
export PYTHONPATH=$PWD/libs PYTHONDONTWRITEBYTECODE=1 OPENBLAS_NUM_THREADS=1
systemctl restart trident-web
runuser -u trident -- runtime/bin/python3 - <<'PY'
import hmac,os,time,httpx
password=hmac.digest(os.environ["BLUE_SECRET"].encode(),b"analyst","sha256").hex()[:24]
with httpx.Client(base_url="http://127.0.0.1:18041",trust_env=False,timeout=10) as c:
    for _ in range(45):
        try:
            if c.get("/telemetry").status_code==401:
                break
        except httpx.ConnectError:
            pass
        time.sleep(1)
    else:
        raise SystemExit("Console not ready")
    for view in ("overview","events","network","incidents","detection","mitre","ai","response","sources","reports","settings"):
        response=c.get("/telemetry",params={"view":view},auth=("analyst",password))
        response.raise_for_status()
        if 'aria-current="page"' not in response.text:
            raise SystemExit("Unexpected dashboard response")
        print(view,"OK")
PY
trap - EXIT
echo "Dashboard updated. Refresh /telemetry."
