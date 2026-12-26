#!/bin/bash
# LIN02, as root: scenario.sh cron|sudoers|systemd|benign|outbound. Blue self-tests with a synthetic user over SSH.
# cron    T1053.003, a cron change through sudo and then another root command. Expect one R-LIN-1 case.
# sudoers T1548.003, a new file in sudoers.d. Expect one R-LIN-2 case.
# systemd T1543.002, a new unit file that is never enabled. Expect a record with key systemd, and R-LIN-1 because a root command follows.
# benign  the same user reads those files and runs root commands but changes nothing. Expect no case.
# outbound the same user opens a connection to a documentation address that is never reachable. Expect one record with the destination.
# The files written hold only a comment. They are removed at the end, and so is the temporary key.
set -euo pipefail
home=/home/labuser01; key=$(mktemp -u /root/.scenario.XXXX)
trap 'rm -f "$key" "$key.pub" /etc/cron.d/trident-selftest /etc/sudoers.d/trident-selftest /etc/systemd/system/trident-selftest.service; rm -rf "$home/.ssh"' EXIT
ssh-keygen -q -t ed25519 -N '' -f "$key"
install -d -o labuser01 -g labuser01 -m 700 "$home/.ssh"
install -o labuser01 -g labuser01 -m 600 "$key.pub" "$home/.ssh/authorized_keys"
go() { ssh -i "$key" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR labuser01@10.41.20.42 "$@"; }
date -u +%FT%TZ
note='# TRIDENT synthetic self-test, runs nothing'
case ${1:?cron, sudoers, systemd, benign or outbound} in
cron) go "echo '$note' | sudo tee /etc/cron.d/trident-selftest >/dev/null; sleep 2; sudo /usr/bin/id -u" ;;
sudoers) go "echo '$note' | sudo tee /etc/sudoers.d/trident-selftest >/dev/null" ;;
systemd) go "echo '$note' | sudo tee /etc/systemd/system/trident-selftest.service >/dev/null; sleep 2; sudo /usr/bin/id -u" ;;
benign) go "sudo cat /etc/crontab /etc/sudoers >/dev/null; sudo ls /etc/cron.d >/dev/null; sleep 2; sudo /usr/bin/id -u" ;;
outbound) go 'timeout 3 bash -c "</dev/tcp/203.0.113.10/443" 2>/dev/null || true' ;;
*) exit 1 ;;
esac
sleep 1
[[ $1 == benign ]] || ausearch --input-logs -k "$1" -i -ts recent 2>/dev/null | grep -E 'type=SYSCALL' | grep -E "comm=(tee|bash)" | tail -n 1 | cut -c1-400
