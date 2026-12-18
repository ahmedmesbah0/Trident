#!/bin/bash
set -euo pipefail
umask 077
cd /opt/trident
if ! id trident >/dev/null 2>&1; then
    useradd --system --no-create-home --home-dir /opt/trident --shell /usr/sbin/nologin trident
fi
chmod 755 /opt/trident
install -d -o trident -g trident -m 700 state
export PYTHONPATH=$PWD/libs
unit() {
    local service=$1 args=$2 group=$3
    cat > "/etc/systemd/system/trident-$service.service" <<EOF
[Unit]
Description=TRIDENT $service
After=network.target
[Service]
User=trident
Group=trident
$group
WorkingDirectory=/opt/trident
EnvironmentFile=/opt/trident/config.env
Environment=PYTHONPATH=/opt/trident/libs PYTHONDONTWRITEBYTECODE=1 OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1
ExecStart=/opt/trident/runtime/bin/python3 -u $args
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
UMask=0077
[Install]
WantedBy=multi-user.target
EOF
    chmod 644 "/etc/systemd/system/trident-$service.service"
    systemctl daemon-reload
    systemctl enable "trident-$service"
    systemctl restart "trident-$service"
}
case "$(hostname -s)" in
blue-soc)
    if [[ ! -s config.env ]]; then
        runtime/bin/python3 - <<'PY' > config.env
import secrets
print("MODE=lab")
print("BLUE_SECRET="+secrets.token_hex(32))
print("SYNTHETIC_LAB=yes")
print("DATABASE_URL=/opt/trident/state/events.db")
PY
    fi
    if [[ ! -s soc.crt || ! -s soc.key ]]; then
        openssl req -x509 -newkey rsa:2048 -nodes -days 90 -keyout soc.key -out soc.crt \
            -subj '/CN=blue-soc' -addext 'subjectAltName=IP:10.41.20.20'
    fi
    chown root:trident soc.key
    chmod 640 soc.key
    chmod 644 soc.crt
    set -a
    source config.env
    set +a
    runtime/bin/python3 - <<'PY' > agent.env
import hmac,os
print("BLUE_COLLECTOR_PASSWORD="+hmac.digest(os.environ["BLUE_SECRET"].encode(),b"LIN01","sha256").hex()[:24])
PY
    # The first bootstrap ran check.py as root before the first ingest.
    if [[ -f state/events.db && ! -L state/events.db && -O state/events.db ]]; then
        chown -h trident:trident state/events.db
        chmod 600 state/events.db
    fi
    unit web '-m uvicorn blue.web:app --host 127.0.0.1 --port 18041' ''
    unit ingest '-m uvicorn blue.ingest:app --host 10.41.20.20 --port 18042 --ssl-certfile soc.crt --ssl-keyfile soc.key' ''
    runtime/bin/python3 - <<'PY'
import httpx,ssl,time
for url,ctx,expected in [("http://127.0.0.1:18041/telemetry",True,401),
        ("https://10.41.20.20:18042/telemetry",ssl.create_default_context(cafile="soc.crt"),404)]:
    for i in range(40):
        try:
            if httpx.get(url,verify=ctx,trust_env=False).status_code==expected:
                break
        except httpx.ConnectError:
            pass
        time.sleep(1)
    else:
        raise SystemExit("Check journalctl -u trident-web -u trident-ingest")
print("SOC HTTP and HTTPS ready")
PY
    ;;
lin01)
    chmod 644 soc.crt
    chmod 600 config.env
    unit auth 'auth.py' 'SupplementaryGroups=systemd-journal'
    ;;
*) exit 1 ;;
esac
