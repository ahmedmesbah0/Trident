# WS01, through the guest agent. CPU and memory with and without Sysmon and the collector, under the same small workload. About 4 minutes.
$ErrorActionPreference = 'Stop'
$cores = (Get-CimInstance Win32_ComputerSystem).NumberOfLogicalProcessors
function Get-Cpu { $t = @{}; Get-Process | ForEach-Object { $t[$_.ProcessName] += [double]$_.CPU }; $t }
function Measure-Phase($phase) {
    $before = Get-Cpu
    # One new process and one small file every second is the workload.
    $rows = 1..50 | ForEach-Object {
        Start-Process cmd.exe '/c exit' -WindowStyle Hidden
        Set-Content "$env:TEMP\trident-load.txt" $_
        $s = (Get-Counter '\Processor(_Total)\% Processor Time', '\Memory\Available MBytes' -SampleInterval 1).CounterSamples
        [pscustomobject]@{ cpu = $s[0].CookedValue; mem = $s[1].CookedValue }
    }
    $c = $rows.cpu | Sort-Object
    '{0}: samples {1}, CPU mean {2:n1} % median {3:n1} % p95 {4:n1} %, free memory {5:n0} MB' -f $phase, $rows.Count, ($c | Measure-Object -Average).Average, $c[25], $c[47], ($rows.mem | Measure-Object -Average).Average
    $after = Get-Cpu
    '  busiest: ' + (($after.Keys | ForEach-Object { [pscustomobject]@{ n = $_; s = $after[$_] - $before[$_] } } | Sort-Object s -Descending | Select-Object -First 5 | ForEach-Object { '{0} {1:n1} s' -f $_.n, $_.s }) -join ', ')
}
function Get-Own {
    $ids = @((Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object CommandLine -like '*TRIDENT\collector.ps1*').ProcessId) + @((Get-Process Sysmon64 -ErrorAction SilentlyContinue).Id)
    $p = Get-Process -Id $ids
    [pscustomobject]@{ cpu = ($p | Measure-Object CPU -Sum).Sum; mem = ($p | Measure-Object WorkingSet64 -Sum).Sum / 1MB }
}
# The Sysmon service refuses to stop, so it is removed for the first phase and installed again with the same configuration.
try {
    Stop-ScheduledTask 'TRIDENT collector'
    cmd /c 'C:\Windows\sysmon64.exe -u >nul 2>&1'
    Start-Sleep 5
    if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) { throw 'Sysmon is still installed' }
    Measure-Phase 'without'
}
finally {
    if (-not (Get-Service Sysmon64 -ErrorAction SilentlyContinue)) {
        if (-not (Test-Path C:\Windows\sysmon64.exe)) { Copy-Item ((Get-Volume | Where-Object FileSystemLabel -eq 'TOOLS').DriveLetter + ':\sysmon64.exe') C:\Windows\ }
        cmd /c 'C:\Windows\sysmon64.exe -accepteula -i C:\Windows\config.xml >nul 2>&1'
    }
    Start-ScheduledTask 'TRIDENT collector'
}
Start-Sleep 120   # let the antivirus finish with the newly installed files
$a = Get-Own
Measure-Phase 'with'
$b = Get-Own
'Sysmon and collector processes: {0:n2} CPU seconds in the phase on {1} cores, {2:n0} MB working set' -f ($b.cpu - $a.cpu), $cores, $b.mem
Remove-Item "$env:TEMP\trident-load.txt" -ErrorAction SilentlyContinue
