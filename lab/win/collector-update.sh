#!/bin/bash
# From the repo root on the laptop. DC01 and WS01 must run. Replaces the collector script on both, without the TOOLS disc.
set -euo pipefail
host="ssh -i $HOME/.ssh/trident_lab root@172.16.1.10"
data=$(sed 's/\r$//; s/$/\r/' lab/win/collector.ps1 | base64 -w0); want=$(base64 -d <<< "$data" | sha256sum | cut -c1-64 | tr a-f A-F)
for id in 4112 4116; do
    ( echo "\$f = 'C:\\Program Files\\TRIDENT\\collector.ps1'; \$n = New-TemporaryFile; [IO.File]::WriteAllBytes(\$n, [Convert]::FromBase64String('$data'))
Stop-ScheduledTask 'TRIDENT collector'; Copy-Item \$n \$f -Force; Remove-Item \$n; Start-ScheduledTask 'TRIDENT collector'; Start-Sleep 5
if ((Get-FileHash \$f).Hash -ne '$want') { 'NOT UPDATED' }; \"\$env:COMPUTERNAME \$((Get-ScheduledTask 'TRIDENT collector').State)\"" |
        $host "GXT=60 /root/gx $id powershell.exe -NoProfile -Command -" 2>&1 | grep -v cmatrix ) &
done; wait
