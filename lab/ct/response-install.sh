#!/bin/bash
# Runs inside blue-soc or lin01 with the new files staged in /opt/trident/response-stage. Restores the old code on failure.
set -euo pipefail
umask 077
cd /opt/trident
[[ -f .course-lab ]]
stage=/opt/trident/response-stage
unit() { # name description env-lines exec
    cat > "/etc/systemd/system/$1.service" <<EOF
[Unit]
Description=$2
After=network.target
[Service]
User=trident
Group=trident
WorkingDirectory=/opt/trident
$3
Environment=PYTHONPATH=/opt/trident/libs PYTHONDONTWRITEBYTECODE=1 OPENBLAS_NUM_THREADS=1
ExecStart=/opt/trident/runtime/bin/python3 -u $4
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
UMask=0077
[Install]
WantedBy=multi-user.target
EOF
    chmod 644 "/etc/systemd/system/$1.service"
    systemctl daemon-reload
    systemctl enable -q "$1"
    systemctl restart "$1"
}
case "$(hostname -s)" in
blue-soc)
    backup=$(mktemp -d /opt/trident/code-backup.XXXXXX)
    cp -a blue syslog_collector.py "$backup/"
    restore() { echo 'Failed, restoring previous code.' >&2; cp -a "$backup/blue/." blue/; cp -a "$backup/syslog_collector.py" .; systemctl restart trident-web trident-ingest trident-syslog; }
    trap restore EXIT
    install -m 0644 "$stage"/blue/* blue/
    install -m 0644 "$stage/syslog-collector.py" syslog_collector.py
    install -m 0644 "$stage/response-worker.py" response_worker.py
    install -m 0644 "$stage/dns-probe.py" dns_probe.py
    asset=$(sed -n "s/^ASSET_MAP='{\"LIN01\":\"\([0-9a-f-]*\)\".*/\1/p" config.env)
    [[ -n $asset ]]
    # Firewall events carry an address, host events carry a name. Both must reach the same GRC asset.
    sed -i "s/^ASSET_MAP=.*/ASSET_MAP='{\"LIN01\":\"$asset\",\"10.41.20.41\":\"$asset\"}'/" config.env
    grep -q '^RESPONSE_TARGETS=' config.env || echo "RESPONSE_TARGETS='{\"LIN01\":{\"asset\":\"$asset\",\"ip\":\"10.41.20.41\",\"role\":\"linux\",\"criticality_tier\":3}}'" >> config.env
    grep -q '^OPN_URL=' response.env || { grep '^OPN_URL=' opnsense-api.env; echo OPN_CA=/opt/trident/opnsense.crt; } >> response.env
    chown root:root response.env opnsense-api.env opnsense-root.txt; chmod 600 response.env opnsense-api.env opnsense-root.txt
    systemctl restart trident-ingest trident-web trident-syslog
    unit trident-response "TRIDENT containment worker (approved requests only)" $'EnvironmentFile=/opt/trident/config.env\nEnvironmentFile=/opt/trident/response.env' response_worker.py
    sleep 6
    for s in trident-web trident-ingest trident-syslog trident-response trident-router; do systemctl is-active -q $s || { echo "$s down"; journalctl -u $s -n 15 --no-pager; exit 1; }; done
    trap - EXIT
    ;;
lin01)
    cp -p auth.py auth.py.bak
    install -m 0755 "$stage/auth.py" auth.py
    install -m 0755 "$stage/probe-agent.py" probe_agent.py
    unit trident-probe "TRIDENT containment probe (answers blue-soc only)" $'EnvironmentFile=/opt/trident/config.env\nAmbientCapabilities=CAP_NET_RAW\nCapabilityBoundingSet=CAP_NET_RAW' probe_agent.py
    systemctl restart trident-auth
    sleep 3
    systemctl is-active trident-auth trident-probe
    ;;
*) exit 1 ;;
esac
rm -rf "$stage"
echo "installed on $(hostname -s)"
