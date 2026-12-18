#!/bin/bash
set -euo pipefail
cd /tmp
mkdir soc agent
tar -xzf /pkg/soc.tgz -C soc
tar -xzf /pkg/agent.tgz -C agent
cd agent
PYTHONPATH=$PWD/libs runtime/bin/python3 -c 'import httpx, ssl; print("LIN01 runtime OK")'
cd ../soc
mkdir state
export MODE=lab DATABASE_URL=$PWD/state/events.db OPENBLAS_NUM_THREADS=1 PYTHONPATH=$PWD/libs
export BLUE_SECRET=$(runtime/bin/python3 -c 'import secrets;print(secrets.token_hex(32))')
runtime/bin/python3 -m uvicorn blue.web:app --port 18041 &
web=$!
runtime/bin/python3 -m uvicorn blue.ingest:app --port 18042 &
ingest=$!
trap 'kill $web $ingest' EXIT
runtime/bin/python3 - <<'PY'
import time, httpx
for port,expected in [(18041,401),(18042,404)]:
    for i in range(25):
        try:
            r=httpx.get(f"http://127.0.0.1:{port}/telemetry",trust_env=False)
            assert r.status_code==expected
            break
        except httpx.ConnectError:
            time.sleep(1)
    else: raise SystemExit("Startup failed")
print("Offline console and ingest boundaries OK")
PY
runtime/bin/python3 check.py
