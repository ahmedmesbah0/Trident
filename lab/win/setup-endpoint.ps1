# DC01 and WS01, through the guest agent, with the TOOLS disc inserted. Installs Sysmon and the collector. Safe to repeat.
# Input on stdin: JSON with the collector password of this host.
$ErrorActionPreference = 'Stop'
$disc = (Get-Volume | Where-Object FileSystemLabel -eq 'TOOLS').DriveLetter + ':'
$sig = Get-AuthenticodeSignature "$disc\sysmon64.exe"
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { throw "Sysmon signature: $($sig.Status)" }
Copy-Item "$disc\config.xml" C:\Windows\ -Force
if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) { cmd /c 'C:\Windows\sysmon64.exe -c C:\Windows\config.xml >nul 2>&1' }   # the running service locks its own file
else {
    Copy-Item "$disc\sysmon64.exe" C:\Windows\ -Force
    cmd /c 'C:\Windows\sysmon64.exe -accepteula -i C:\Windows\config.xml >nul 2>&1'
}
$dir = 'C:\Program Files\TRIDENT'
New-Item -ItemType Directory -Force $dir, "$dir\state" | Out-Null
icacls $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
Copy-Item "$disc\collector.ps1" $dir -Force
[IO.File]::WriteAllText("$dir\collector.secret", $secret.collector)
Import-Certificate "$disc\soc.crt" -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
wevtutil sl Security /ms:134217728
$cmd = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command `"& '$dir\collector.ps1' *>> '$dir\state\collector.log'`""
$task = @{
    Action    = New-ScheduledTaskAction -Execute powershell.exe -Argument $cmd
    Trigger   = New-ScheduledTaskTrigger -AtStartup
    Principal = New-ScheduledTaskPrincipal -UserId SYSTEM -RunLevel Highest
    Settings  = New-ScheduledTaskSettingsSet -ExecutionTimeLimit 0 -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
}
Stop-ScheduledTask 'TRIDENT collector' -ErrorAction SilentlyContinue
Register-ScheduledTask 'TRIDENT collector' @task -Force | Out-Null
Start-ScheduledTask 'TRIDENT collector'
Start-Sleep 12
"SYSMON $((Get-Service Sysmon64).Status) $((Get-Item C:\Windows\sysmon64.exe).VersionInfo.FileVersion) signature $($sig.Status)"
"TASK $((Get-ScheduledTask 'TRIDENT collector').State)"
Get-Content "$dir\state\collector.log" -Tail 5 -ErrorAction SilentlyContinue
