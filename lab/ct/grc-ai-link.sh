#!/bin/bash
# From the repo root on the laptop. Connects GRC to the AI broker of blue-soc and installs the local embedding model.
#   bash lab/ct/grc-ai-link.sh model   copy the bundle of CT 4199 (grc-embed-build.sh) into GRC, install pgvector
#   bash lab/ct/grc-ai-link.sh broker  start the GRC side of the broker on blue-soc and share its token with GRC
# The provider key stays on blue-soc. The token goes from container to container and is never printed.
set -euo pipefail
pve=(ssh -i ~/.ssh/trident_lab root@172.16.1.10)
case ${1:-} in
model)
    "${pve[@]}" 'set -eo pipefail; pct exec 4199 -- tar -C /build/embed -c . | pct exec 4114 -- sh -c "rm -rf /tmp/embed; mkdir /tmp/embed; tar -x -C /tmp/embed"; pct exec 4114 -- bash -s' <<'EOF'
set -euo pipefail
cd /tmp/embed; sha256sum -c --quiet SHA256SUMS
dpkg -i debs/*.deb >/dev/null
rm -rf /opt/grc/vec-libs /opt/grc/model; mv vec-libs model /opt/grc/
chown -R root:grc /opt/grc/vec-libs /opt/grc/model; chmod -R u=rwX,g=rX,o=rX /opt/grc/vec-libs /opt/grc/model
cd /tmp; rm -rf /tmp/embed
runuser -u postgres -- psql -qd grc -c 'CREATE EXTENSION IF NOT EXISTS vector'
mkdir -p /etc/systemd/system/trident-grc.service.d
printf '[Service]\nEnvironment=PYTHONPATH=/opt/grc/libs:/opt/grc/vec-libs PYTHONDONTWRITEBYTECODE=1\n' > /etc/systemd/system/trident-grc.service.d/embed.conf
chmod 755 /etc/systemd/system/trident-grc.service.d; chmod 644 /etc/systemd/system/trident-grc.service.d/embed.conf
systemctl daemon-reload; systemctl restart trident-grc
runuser -u postgres -- psql -d grc -Atc "SELECT 'pgvector ' || extversion FROM pg_extension WHERE extname='vector'"
EOF
    ;;
broker)
    "${pve[@]}" 'pct exec 4110 -- bash -s' <<'EOF'
set -euo pipefail
umask 077
cd /opt/trident
[[ $(hostname -s) == blue-soc && -s ai.env && -f blue/grc_ai.py ]]
[[ -s grc-ai.env ]] || echo "GRC_AI_TOKEN=$(openssl rand -hex 32)" > grc-ai.env
cat > /etc/systemd/system/trident-grc-ai.service <<'UNIT'
[Unit]
Description=TRIDENT AI broker for GRC (fixed tasks, lab network only)
After=network-online.target
[Service]
User=trident
Group=trident
WorkingDirectory=/opt/trident
EnvironmentFile=/opt/trident/config.env
EnvironmentFile=/opt/trident/ai.env
EnvironmentFile=/opt/trident/grc-ai.env
Environment=PYTHONPATH=/opt/trident/libs PYTHONDONTWRITEBYTECODE=1
ExecStart=/opt/trident/runtime/bin/python3 -u -m uvicorn blue.grc_ai:app --host 10.41.20.20 --port 18044 --ssl-certfile soc.crt --ssl-keyfile soc.key
IPAddressDeny=10.41.20.0/24
IPAddressAllow=10.41.20.30 10.41.20.20
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/opt/trident/state
ProtectHome=yes
PrivateTmp=yes
Restart=on-failure
[Install]
WantedBy=multi-user.target
UNIT
chmod 644 /etc/systemd/system/trident-grc-ai.service
systemctl daemon-reload; systemctl enable -q trident-grc-ai; systemctl restart trident-grc-ai; sleep 3; systemctl is-active trident-grc-ai
EOF
    "${pve[@]}" 'set -eo pipefail; pct exec 4110 -- sh -c "sed s/^GRC_AI_TOKEN/AI_TOKEN/ /opt/trident/grc-ai.env; echo AI_URL=https://10.41.20.20:18044; echo AI_CA=/opt/grc/tls/soc.crt" | pct exec 4114 -- sh -c "umask 077; cat > /tmp/ai.new"
pct exec 4110 -- cat /opt/trident/soc.crt | pct exec 4114 -- sh -c "cat > /opt/grc/tls/soc.crt; chmod 644 /opt/grc/tls/soc.crt"
pct exec 4114 -- sh -c "cd /opt/grc && sed -i /^AI_/d config.env && cat /tmp/ai.new >> config.env && rm /tmp/ai.new && chown grc:grc config.env tls/soc.crt && chmod 600 config.env && systemctl restart trident-grc && sleep 3 && systemctl is-active trident-grc"'
    ;;
*) sed -n 2,6p "$0"; exit 1 ;;
esac
