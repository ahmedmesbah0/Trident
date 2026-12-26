#!/bin/bash
# First boot of LIN02, from the seed disc. No network is used.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
dpkg --purge systemd-timesyncd  # conflicts with chrony
dpkg -i /mnt/seed/debs/*.deb
systemctl enable --now qemu-guest-agent
useradd --system --no-create-home --home-dir /opt/trident --shell /usr/sbin/nologin trident || true
usermod -aG systemd-journal trident
sed -i 's/^log_format.*/log_format = RAW/;s/^log_group.*/log_group = trident/' /etc/audit/auditd.conf
install -m 0640 /mnt/seed/blue.rules /etc/audit/rules.d/blue.rules
rm -f /etc/audit/rules.d/audit.rules
systemctl enable auditd; systemctl restart auditd; augenrules --load
mkdir -p /opt/trident; tar -xzf /mnt/seed/agent.tgz --no-same-owner -C /opt/trident
install -d -o trident -g trident -m 700 /opt/trident/state
echo 'labuser01 ALL=(root) NOPASSWD: ALL' > /etc/sudoers.d/labuser01; chmod 440 /etc/sudoers.d/labuser01  # synthetic weak setting for the scenario
printf 'server 10.41.20.1 iburst\nmakestep 1 3\ndriftfile /var/lib/chrony/chrony.drift\nrtcsync\n' > /etc/chrony/chrony.conf
systemctl enable chrony; systemctl restart chrony
systemctl disable --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades snapd.service snapd.socket 2>/dev/null || true
cat > /etc/systemd/system/trident-auth.service <<'U'
[Unit]
Description=TRIDENT login and audit collector
After=network.target auditd.service
[Service]
User=trident
Group=trident
WorkingDirectory=/opt/trident
EnvironmentFile=/opt/trident/config.env
Environment=PYTHONPATH=/opt/trident:/opt/trident/libs PYTHONDONTWRITEBYTECODE=1
ExecStart=/opt/trident/runtime/bin/python3 -u auth.py
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/opt/trident/state
UMask=0077
[Install]
WantedBy=multi-user.target
U
systemctl daemon-reload; systemctl enable trident-auth
echo SETUP-DONE
