#!/bin/sh
set -eu
export PYTHONDONTWRITEBYTECODE=1
cd /tmp
tar -xzf /out/python.tgz
mkdir soc agent
cp -a /usr/local/lib/python3.14/site-packages soc/libs
mkdir agent/libs
cd soc/libs
cp -a httpx* httpcore* anyio* certifi* idna* h11* typing_extensions* ../../agent/libs/
cd /tmp
cp -a /app/blue /app/contracts /app/tests soc/
cp /src/check.py soc/
cp /src/auth.py agent/
cp -a runtime soc/
mv runtime agent/
for name in soc agent; do
 (cd "$name"
 export PYTHONPATH=$PWD/libs
 if [ "$name" = soc ]; then
   MODE=lab runtime/bin/python3 -c 'import blue.web,blue.ingest,uvicorn; print("SOC imports OK")'
 else
   runtime/bin/python3 -c 'import httpx,ssl; print("Collector imports OK")'
 fi
 tar --exclude=__pycache__ -czf /out/$name.tgz .)
done
