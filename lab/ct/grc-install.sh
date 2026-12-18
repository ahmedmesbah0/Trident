#!/bin/bash
# Runs inside the trident-grc CT.
set -euo pipefail
umask 077
cd /opt/grc
IP=10.41.20.30
id grc >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /opt/grc --shell /usr/sbin/nologin grc
rm -rf runtime libs contracts app.py assets.json
tar --no-same-owner -xzf bundle.tgz && rm bundle.tgz
systemctl enable --now postgresql >/dev/null 2>&1
for _ in $(seq 30); do runuser -u postgres -- pg_isready -q && break; sleep 1; done

mkdir -p tls
if [[ ! -s config.env ]]; then
    db=$(openssl rand -hex 24)
    {
        echo "BLUE_TOKEN=$(openssl rand -hex 32)"
        echo "RED_TOKEN=$(openssl rand -hex 32)"
        echo "PGHOST=127.0.0.1"
        echo "PGUSER=grc"
        echo "PGDATABASE=grc"
        echo "PGPASSWORD=$db"
    } > config.env
    runuser -u postgres -- psql -qv ON_ERROR_STOP=1 <<SQL
DO \$\$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='grc') THEN CREATE ROLE grc LOGIN PASSWORD '$db'; ELSE ALTER ROLE grc PASSWORD '$db'; END IF; END \$\$;
SQL
    runuser -u postgres -- psql -qtc "SELECT 1 FROM pg_database WHERE datname='grc'" | grep -q 1 \
        || runuser -u postgres -- createdb -O grc -E UTF8 -T template0 --locale=C.UTF-8 grc
fi
if [[ ! -s tls/grc.crt ]]; then
    openssl req -x509 -newkey rsa:3072 -nodes -days 90 -subj "/CN=trident-grc" \
        -addext "subjectAltName=IP:$IP,IP:127.0.0.1,DNS:trident-grc,DNS:localhost" -keyout tls/grc.key -out tls/grc.crt 2>/dev/null
fi
# Only the Blue token is exported for blue-soc. RED_TOKEN and the DB password stay in this CT.
{ echo "GRC_URL=https://$IP:8443"; grep '^BLUE_TOKEN=' config.env | sed 's/^BLUE_TOKEN=/GRC_TOKEN=/'; } > blue-share.env
chown -R grc:grc /opt/grc
chmod 600 config.env tls/grc.key; chmod 644 tls/grc.crt; chmod 600 blue-share.env; chown root:root blue-share.env
chmod 755 /opt/grc

cat > /etc/systemd/system/trident-grc.service <<EOF
[Unit]
Description=TRIDENT GRC exchange
After=network.target postgresql.service
[Service]
User=grc
Group=grc
WorkingDirectory=/opt/grc
EnvironmentFile=/opt/grc/config.env
Environment=PYTHONPATH=/opt/grc/libs PYTHONDONTWRITEBYTECODE=1
ExecStart=/usr/bin/python3 -m uvicorn app:app --host $IP --port 8443 --ssl-certfile /opt/grc/tls/grc.crt --ssl-keyfile /opt/grc/tls/grc.key
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
UMask=0077
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable trident-grc >/dev/null 2>&1
systemctl restart trident-grc
for _ in $(seq 30); do
    if PYTHONPATH=libs /usr/bin/python3 -c "import ssl,urllib.request as u;u.urlopen('https://$IP:8443/health',context=ssl.create_default_context(cafile='tls/grc.crt'))" 2>/dev/null; then
        echo "GRC healthy"; exit 0
    fi
    sleep 1
done
journalctl -u trident-grc -n 20 --no-pager >&2
exit 1
