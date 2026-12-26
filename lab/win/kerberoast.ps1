# WS01, through the guest agent. Blue self-test for T1558.003 against synthetic service accounts only. Tickets are asked for and thrown away.
# Control: one account opens one service twice. Attack: another account asks for three different services within seconds.
# Input on stdin: JSON with the labuser password.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IdentityModel
function Ask($user, $spn) {
    $login = New-Object Net.NetworkCredential $user, $secret.labuser, 'trident.lab'
    $t = New-Object IdentityModel.Tokens.KerberosRequestorSecurityToken $spn, 'Impersonation', $login, ([guid]::NewGuid().ToString())
    "$user $spn $($t.GetRequest().Length) bytes"
}
'CONTROL ' + (Get-Date).ToUniversalTime().ToString('s') + 'Z'
1..2 | ForEach-Object { Ask labuser06 'MSSQLSvc/sql.trident.lab:1433'; Start-Sleep 1 }
Start-Sleep 14
'ATTACK ' + (Get-Date).ToUniversalTime().ToString('s') + 'Z'
'MSSQLSvc/sql.trident.lab:1433', 'HTTP/web.trident.lab', 'MSSQLSvc/report.trident.lab:1433' | ForEach-Object { Ask labuser07 $_ }
