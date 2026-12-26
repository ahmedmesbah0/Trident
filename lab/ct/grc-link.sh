#!/bin/bash
# Runs inside blue-soc. Points Blue enrichment and incident delivery at the GRC CT.
set -euo pipefail
umask 077
cd /opt/trident
[[ $(hostname -s) == blue-soc && -f .course-lab ]]
cp -p config.env "config.env.bak.$(date +%s)"
[[ -f blue/ingest.py ]] && cp -p blue/ingest.py blue/ingest.py.bak
mv blue/ingest.py.new blue/ingest.py
asset=$(PYTHONPATH=libs runtime/bin/python3 - <<'PY'
import uuid
print(uuid.uuid5(uuid.NAMESPACE_URL, "trident-lab/lin01"))
PY
)
sed -i '/^GRC_\|^ASSET_MAP=/d' config.env
cat grc-share.env >> config.env
echo "GRC_CA=/opt/trident/grc.crt" >> config.env
echo "ASSET_MAP='{\"LIN01\":\"$asset\",\"10.41.20.41\":\"$asset\"}'" >> config.env
chown root:trident config.env; chmod 640 config.env
chown root:trident grc.crt grc_delivery.py; rm -f grc-share.env

cat > /etc/systemd/system/trident-grc-delivery.service <<'EOF'
[Unit]
Description=TRIDENT incident outbox delivery to GRC
[Service]
Type=oneshot
User=trident
Group=trident
WorkingDirectory=/opt/trident
EnvironmentFile=/opt/trident/config.env
Environment=PYTHONPATH=/opt/trident:/opt/trident/libs PYTHONDONTWRITEBYTECODE=1
ExecStart=/opt/trident/runtime/bin/python3 /opt/trident/grc_delivery.py
NoNewPrivileges=true
UMask=0077
EOF
cat > /etc/systemd/system/trident-grc-delivery.timer <<'EOF'
[Unit]
Description=Deliver TRIDENT incidents to GRC every minute
[Timer]
OnBootSec=60
OnUnitActiveSec=60
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable --now trident-grc-delivery.timer >/dev/null 2>&1
systemctl restart trident-ingest trident-web
sleep 3
systemctl is-active trident-ingest trident-web
