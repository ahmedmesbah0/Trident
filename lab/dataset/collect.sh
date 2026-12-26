#!/bin/bash
# From the laptop, repo root. collect.sh start|fetch. Starts all three platforms at the same minute, about 95 minutes of work.
# The endpoint machines must run, and lab/dataset/soc.sh must be open on blue-soc.
set -euo pipefail
host="ssh -i $HOME/.ssh/trident_lab root@172.16.1.10"; here=lab/dataset; out=local/dataset; mkdir -p $out
py=python; [[ -x .venv/Scripts/python ]] && py=.venv/Scripts/python; [[ -x .venv/bin/python ]] && py=.venv/bin/python
case ${1:?start or fetch} in
start)
    now=$($host date +%s | tail -n 1); start=$(( (now / 60 + 4) * 60 )); echo $start > $out/start
    for p in windows linux network; do
        $py $here/plan.py $here/plan.json $p | $py -c "import json,sys; print(json.dumps(dict(start=$start, server='10.41.20.1', host='10.41.20.42', runs=json.load(sys.stdin))))" > $out/$p.json
    done
    tar -cf - -C $out windows.json linux.json network.json -C "$PWD/$here" linux.py -C "$PWD/lab/win" dataset.ps1 | $host '
        set -e; rm -rf /root/trident-ds; mkdir -m 700 /root/trident-ds; cd /root/trident-ds; tar xf -
        # LIN02: four synthetic people who may use sudo, reached with a temporary key
        /root/gx 4115 bash -s <<"L"
set -e
[ -f /root/.dataset ] || ssh-keygen -q -t ed25519 -N "" -f /root/.dataset
for i in 1 2 3 4; do u=ds0$i
    id $u >/dev/null 2>&1 || useradd -m -s /bin/bash -u 111$i $u
    install -d -o $u -g $u -m 700 /home/$u/.ssh; install -o $u -g $u -m 600 /root/.dataset.pub /home/$u/.ssh/authorized_keys
    echo "$u ALL=(root) NOPASSWD: ALL" > /etc/sudoers.d/$u; chmod 440 /etc/sudoers.d/$u
done
echo "# TRIDENT dataset, runs nothing" > /etc/cron.d/trident-maintenance
ssh -i /root/.dataset -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR ds01@10.41.20.42 sudo id -u
L
        for f in linux.json linux.py; do /root/gx 4115 bash -c "cat > /root/ds-$f" < $f; done
        /root/gx 4115 bash -c "setsid sh -c \"python3 /root/ds-linux.py < /root/ds-linux.json > /root/ds.log 2>&1\" </dev/null >/dev/null 2>&1 & sleep 1; pgrep -fc ds-linux.py"
        pct push 4113 network.json /root/ds-network.json; pct push 4113 linux.py /root/ds-linux.py
        pct exec 4113 -- bash -c "setsid sh -c \"python3 /root/ds-linux.py < /root/ds-network.json > /root/ds.log 2>&1\" </dev/null >/dev/null 2>&1 & sleep 1; pgrep -fc ds-linux.py"
        /root/gx 4116 powershell.exe -NoProfile -Command "[IO.File]::WriteAllText(\"C:\\Windows\\Temp\\trident-ds.json\", [Console]::In.ReadToEnd()); Remove-Item C:\\Windows\\Temp\\trident-ds.log -ErrorAction SilentlyContinue; (Get-Item C:\\Windows\\Temp\\trident-ds.json).Length" < windows.json
        GXT=6600 systemd-run --quiet --collect --unit trident-ds-windows --setenv GXT=6600 /root/psx 4116 /root/trident-ds/dataset.ps1 labuser=LABUSER_PASSWORD
        sleep 1; systemctl is-active trident-ds-windows; echo "minute 0 at $(date -u -d @'$start' +%FT%TZ)"'
    ;;
fetch)
    $host '/root/gx 4115 cat /root/ds.log' < /dev/null | { grep '^{' || true; } > $out/linux.log
    $host 'pct exec 4113 -- cat /root/ds.log' < /dev/null | { grep '^{' || true; } > $out/network.log
    $host '/root/gx 4116 powershell.exe -NoProfile -Command "Get-Content C:\Windows\Temp\trident-ds.log"' < /dev/null | tr -d '\r' | { grep '^{' || true; } > $out/windows.log
    wc -l $out/*.log
    ;;
esac
