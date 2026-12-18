param(
    [ValidateRange(1024,65535)][int]$LocalPort = 18443,
    [switch]$CheckOnly
)
$ErrorActionPreference = "Stop"
function Get-TridentLoopbackPort([int]$Preferred) {
    foreach ($candidate in @($Preferred, 0)) {
        $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, $candidate)
        try {
            $listener.ExclusiveAddressUse = $true
            $listener.Start()
            return $listener.LocalEndpoint.Port
        } catch [Net.Sockets.SocketException] {
            if ($candidate -eq 0) { throw }
        } finally {
            $listener.Stop()
        }
    }
}
$LocalPort = Get-TridentLoopbackPort $LocalPort
$socket = "/root/trident-grc-4114-$([guid]::NewGuid().ToString('N')).sock"
$forward = "127.0.0.1:${LocalPort}:$socket"
if ($CheckOnly) {
    ssh.exe -G -L $forward root@172.16.1.10 | Select-String '^localforward '
    exit $LASTEXITCODE
}
$relay = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot "grc-relay.py")
$remote = @"
set -eu
test "`$(hostname -s)" = r730xd
test "`$(pct exec 4114 -- hostname -s </dev/null)" = trident-grc
pid=`$(lxc-info -n 4114 -pH)
test "`$pid" -gt 1
exec nsenter --target "`$pid" --net -- python3 - '$socket' '$LocalPort' <<'PYTHON'
$relay
PYTHON
"@
$remote.Replace("`r","") | ssh.exe -T -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -L $forward root@172.16.1.10 'tr -d ''\015'' | bash -s'
exit $LASTEXITCODE
