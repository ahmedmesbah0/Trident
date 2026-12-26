#!/bin/bash
# LIN02, as root. Prepares the host for containment: the signed probe and the isolate helper behind one SSH key.
# Needs probe-agent.py, blue-isolate, blue-isolate.nft and soc.pub (public key of the response worker) in the current folder. Safe to repeat.
set -euo pipefail
[[ $(hostname -s) == lin02 ]]
install -m 0755 probe-agent.py /opt/trident/probe_agent.py
install -m 0755 -o root -g root blue-isolate /usr/local/sbin/blue-isolate
install -m 0644 -o root -g root blue-isolate.nft /etc/blue-isolate.nft
nft -c -f /etc/blue-isolate.nft
id svc-blue >/dev/null 2>&1 || useradd --system --create-home --home-dir /var/lib/svc-blue --shell /bin/sh svc-blue
install -d -o svc-blue -g svc-blue -m 700 /var/lib/svc-blue/.ssh
# The key works from the SOC address only and gives no terminal and no tunnel.
echo "restrict,from=\"10.41.20.20\" $(cat soc.pub)" > /var/lib/svc-blue/.ssh/authorized_keys
chown svc-blue:svc-blue /var/lib/svc-blue/.ssh/authorized_keys; chmod 600 /var/lib/svc-blue/.ssh/authorized_keys
h=/usr/local/sbin/blue-isolate
echo "svc-blue ALL=(root) NOPASSWD: $h status, $h apply, $h release" > /etc/sudoers.d/svc-blue; chmod 440 /etc/sudoers.d/svc-blue; visudo -cq
cat > /etc/systemd/system/trident-probe.service <<'U'
[Unit]
Description=TRIDENT containment probe (answers blue-soc only)
After=network-online.target
[Service]
User=trident
Group=trident
WorkingDirectory=/opt/trident
EnvironmentFile=/opt/trident/config.env
Environment=PYTHONDONTWRITEBYTECODE=1
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
ExecStart=/opt/trident/runtime/bin/python3 -u probe_agent.py
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
[Install]
WantedBy=multi-user.target
U
systemctl daemon-reload; systemctl enable -q trident-probe; systemctl restart trident-probe; sleep 2
systemctl is-active trident-probe; "$h" status
