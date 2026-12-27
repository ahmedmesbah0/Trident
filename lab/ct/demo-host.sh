#!/usr/bin/env bash
# Internal script on the Proxmox host, launched by demo.sh.
set -euo pipefail
umask 077
[[ $(hostname -s) == r730xd && $PWD =~ ^/tmp/trident-demo\.[a-zA-Z0-9]{8}$ ]]
[[ $(pct exec 4114 -- hostname -s) == trident-grc ]]
[[ $(pct exec 4110 -- hostname -s) == blue-soc ]]
[[ $(pct exec 4120 -- hostname -s) == trident-red ]]
dir=$PWD
db=demo_${dir##*.}
db=${db,,}
mkdir config
printf 'RED_TOKEN=%s\n' "$(openssl rand -hex 32)" > config/red
printf 'BLUE_TOKEN=%s\n' "$(openssl rand -hex 32)" > config/blue
pct exec 4114 -- cat /opt/grc/tls/grc.crt > config/ca.crt
cat config/red config/blue > config/server
cleanup() {
    # cleanup(): remove demo files — بينضّف ملفات العرض المؤقتة في الحاويات التلاتة
    for id in 4120 4110 4114; do pct exec "$id" -- rm -rf -- "$dir" || true; done
}
trap cleanup EXIT
for pair in 4114:server 4110:blue 4120:red; do
    id=${pair%:*}
    role=${pair#*:}
    files=(demo/exchange.py tests/blue.json)
    if [[ $role == red ]]; then
        files+=(red/grc_adapter.py evidence/red-sample/report.json)
    else
        files+=("config/$role" config/ca.crt)
    fi
    tar cf - "${files[@]}" | pct exec "$id" -- bash -c "mkdir -m 700 $dir && cd $dir && tar xf -"
done
pct exec 4114 -- bash -s "$dir" "$db" <<'SERVER' &
set -eo pipefail
cd /opt/grc
set -a
. ./config.env
. "$1/config/server"
set +a
export PGDATABASE=$2 PYTHONPATH=/opt/grc/libs:/opt/grc/vec-libs PYTHONDONTWRITEBYTECODE=1 LC_ALL=C.UTF-8
admin() {
    # admin(): isolated database tools — بيشغّل أدوات قاعدة التجربة بحساب إدارة قواعد البيانات
    (cd /tmp; env -u PGHOST -u PGUSER -u PGPASSWORD -u PGDATABASE runuser -u postgres -- "$@")
}
admin createdb -O grc -E UTF8 -T template0 --locale=C.UTF-8 "$2"
trap 'admin dropdb "$2"' EXIT
runuser -u grc -- python3 -m uvicorn app:app --host 10.41.20.30 --port 8444 --ssl-certfile tls/grc.crt --ssl-keyfile tls/grc.key --log-level warning &
pid=$!
trap 'kill "$pid" 2>/dev/null || :; wait "$pid" || :; admin dropdb "$2"' EXIT
for i in {1..150}; do
    kill -0 "$pid"
    if [[ -f $1/end ]]; then
        admin psql -At -d "$2" -c "select source,count(*) from receipts group by source order by source"
        linked=$(admin psql -XAt -v ON_ERROR_STOP=1 -d "$2" <<'SQL'
SELECT count(*) FROM receipts b JOIN receipts r
  ON b.payload->>'finding_id' = r.event_id
 AND b.payload->>'exercise_run_id' = r.payload->>'exercise_run_id'
 AND b.payload->>'target_asset' = r.payload->>'target_asset'
 AND b.payload->>'mitre_technique_id' = r.payload->>'mitre_technique_id'
WHERE b.source = 'BLUE' AND r.source = 'RED';
SQL
        )
        echo "Matched Blue incident and Red finding: $linked"
        [[ $linked == 1 ]]
        exit 0
    fi
    sleep 1
done
exit 1
SERVER
server=$!
finish() {
    # finish(): close temporary service — بيوقف خدمة العرض وبيستنى تنظيف القاعدة المؤقتة
    pct exec 4114 -- touch "$dir/end"
    wait "$server"
}
trap 'finish || true; cleanup' EXIT
pct exec 4114 -- bash -c 'for i in {1..25}; do python3 -c "import ssl,urllib.request as u; u.urlopen(\"https://10.41.20.30:8444/health\",context=ssl.create_default_context(cafile=\"/opt/grc/tls/grc.crt\"),timeout=2)" 2>/dev/null && exit 0; sleep 1; done; exit 1'
blue_check() {
    # blue_check(): use the deployed Blue modules — بيشغّل كود بلو الموجود على السيرفر ببيانات العرض
    pct exec 4110 -- bash -c "cd /opt/trident && set -a && . $dir/config/blue && DEMO_CA=$dir/config/ca.crt PYTHONPATH=$dir:/opt/trident:/opt/trident/libs runtime/bin/python3 -B -m demo.exchange blue ${1:-}"
}
blue_check --profile
pct exec 4120 -- bash -c "cd $dir && python3 -B -m demo.exchange red --export" |
    pct exec 4114 -- bash -c "cd $dir && set -a && . config/server && DEMO_CA=config/ca.crt python3 -B -m demo.exchange red --import"
blue_check
trap cleanup EXIT
finish
