#!/bin/bash
# Runs INSIDE CT 4199. Python libs for the system Python 3.12 + PostgreSQL .debs. Nothing touches the Proxmox host.
set -Eeuo pipefail
export DEBIAN_FRONTEND=noninteractive
rm -rf /build/out /build/work; mkdir -p /build/out/debs /build/work/grc/libs; cd /build/work
(
  echo "[libs] start"
  /build/tool/bin/pip install -q --default-timeout 60 --retries 8 --target grc/libs -r /build/src/GRC/requirements.txt
  cp -a /build/src/GRC/app.py /build/src/GRC/assets.json /build/src/GRC/contracts grc/
  PYTHONPATH=grc/libs python3 -c "import psycopg,fastapi,uvicorn,jsonschema;print('[libs] imports ok')"
  tar --exclude=__pycache__ -C grc -czf /build/out/grc.tgz .
  echo "[libs] done"
) > /build/libs.log 2>&1 &
L=$!
echo "[debs] start"
apt-get update -qq
apt-get install -y -qq --download-only --no-install-recommends postgresql postgresql-client openssl ca-certificates >/dev/null
cp /var/cache/apt/archives/*.deb /build/out/debs/
echo "[debs] done: $(ls /build/out/debs | wc -l) files"
wait $L
cat /build/libs.log
cd /build/out && sha256sum grc.tgz debs/*.deb > SHA256SUMS
du -sh /build/out; echo "BUILD DONE"
