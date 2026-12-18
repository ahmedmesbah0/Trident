$ErrorActionPreference = "Stop"
$socket = "/root/trident-4110-$([guid]::NewGuid().ToString('N')).sock"
$relay = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot "console-relay.py")
$remote = @"
set -eu
test "`$(hostname -s)" = r730xd
test "`$(pct exec 4110 -- hostname -s </dev/null)" = blue-soc
pid=`$(lxc-info -n 4110 -pH)
test "`$pid" -gt 1
exec nsenter --target "`$pid" --net -- python3 - '$socket' <<'PYTHON'
$relay
PYTHON
"@
$remote.Replace("`r","") | ssh.exe -T -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -L "127.0.0.1:18041:$socket" root@172.16.1.10 'tr -d ''\015'' | bash -s'
exit $LASTEXITCODE
