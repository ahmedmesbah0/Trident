# Opens loopback-only tunnels to the SOC dashboard (CT 4110) and the GRC console (CT 4114).
# Keys come from ~/.ssh/config (Host 172.16.1.10). Each tunnel closes by itself after one hour.
$ErrorActionPreference = "Stop"
foreach ($script in "dashboard.ps1", "grc.ps1") {
    Start-Process powershell.exe -WindowStyle Hidden -ArgumentList "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", (Join-Path $PSScriptRoot $script)
}
Start-Sleep -Seconds 8
Start-Process "http://127.0.0.1:18141/telemetry"
Start-Process "https://localhost:18443/"
Write-Host "SOC dashboard : http://127.0.0.1:18141/telemetry  (analyst)"
Write-Host "GRC console   : https://localhost:18443/  (analyst, riskowner, ciso, auditor; the certificate is the lab's own)"
