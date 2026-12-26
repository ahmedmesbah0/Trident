# WS01, through the guest agent. A synthetic user starts a program and asks for a service ticket for the lab SPN account.
# Expect 4688 and Sysmon 1 on WS01 and 4768 and 4769 on DC01, all with the user's name. Input on stdin: JSON with the labuser password.
$ErrorActionPreference = 'Stop'
$name = 'TRIDENT activity'
$code = 'Add-Type -AssemblyName System.IdentityModel; New-Object System.IdentityModel.Tokens.KerberosRequestorSecurityToken MSSQLSvc/sql.trident.lab:1433 | Out-Null; whoami.exe | Out-Null'
$run = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
(Get-Date).ToUniversalTime().ToString('s') + 'Z'
$group = 'S-1-5-32-559'   # Performance Log Users may run batch jobs. Membership lasts for this test only.
try {
    Add-LocalGroupMember -SID $group -Member 'TRIDENT\labuser03'
    Register-ScheduledTask $name -Action (New-ScheduledTaskAction -Execute powershell.exe -Argument "-NoProfile -EncodedCommand $run") -User 'TRIDENT\labuser03' -Password $secret.labuser -Force | Out-Null
    Start-ScheduledTask $name
    Start-Sleep 12
    'result {0}' -f (Get-ScheduledTaskInfo $name).LastTaskResult   # 0 = the ticket was issued
}
finally {
    Unregister-ScheduledTask $name -Confirm:$false -ErrorAction SilentlyContinue
    Remove-LocalGroupMember -SID $group -Member 'TRIDENT\labuser03' -ErrorAction SilentlyContinue
}
