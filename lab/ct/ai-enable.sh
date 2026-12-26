#!/bin/bash
# Runs inside blue-soc. Installs the counts-only AI broker as its own loopback service.
# The provider key is read from stdin line 1 and written to /opt/trident/ai.env (root only). It is never printed.
set -euo pipefail
[[ $(hostname -s) == blue-soc ]]
cd /opt/trident
read -r KEY
[[ $KEY == sk-or-* && ${#KEY} -gt 40 ]] || { echo "Key format not recognised" >&2; exit 1; }
MODEL=${1:-nvidia/nemotron-3.5-super-vl:free}
install -m 0644 -o root -g root /tmp/router.py blue/router.py
umask 077
printf 'AI_PROVIDER=openrouter\nOPENROUTER_API_KEY=%s\nOPENROUTER_MODEL=%s\nAI_TIMEOUT=20\n' "$KEY" "$MODEL" > ai.env
chown root:root ai.env; chmod 600 ai.env
grep -q '^ROUTER_URL=' config.env || printf 'ROUTER_URL=http://127.0.0.1:18043\nROUTER_TIMEOUT=30\n' >> config.env
grep -q '^AI_PROVIDER=' config.env || echo 'AI_PROVIDER=openrouter' >> config.env
cat > /etc/systemd/system/trident-router.service <<UNIT
[Unit]
Description=TRIDENT counts-only AI broker (loopback)
After=network-online.target
[Service]
User=trident
WorkingDirectory=/opt/trident
EnvironmentFile=/opt/trident/ai.env
Environment=PYTHONPATH=/opt/trident/libs PYTHONDONTWRITEBYTECODE=1
ExecStart=/opt/trident/runtime/bin/python3 -u -m uvicorn blue.router:app --host 127.0.0.1 --port 18043
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
Restart=on-failure
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now trident-router >/dev/null
systemctl restart trident-web
sleep 3
systemctl is-active trident-router trident-web
