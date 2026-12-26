# WS01, through the guest agent. Joins trident.lab. Reboot afterwards. Input on stdin: JSON with the domain admin password.
$ErrorActionPreference = 'Stop'
if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) { 'ALREADY JOINED'; return }
w32tm /config /syncfromflags:domhier /update | Out-Null
$cred = New-Object PSCredential 'TRIDENT\Administrator', (ConvertTo-SecureString $secret.domain -AsPlainText -Force)
Add-Computer -DomainName trident.lab -Credential $cred -WarningAction SilentlyContinue
'JOINED, reboot needed'
