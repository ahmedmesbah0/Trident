# DC01 and WS01. Sends selected Security and Sysmon events to blue-soc over HTTPS, one record per request.
# A bookmark per log survives restarts, so nothing is sent twice and a burst is not lost.
param([switch]$Once)
$ErrorActionPreference = 'Stop'
$dir = 'C:\Program Files\TRIDENT'
$name = $env:COMPUTERNAME
if ($name -notin 'DC01', 'WS01') { throw 'Wrong lab host' }
$url = 'https://10.41.20.20:18042/api/v1/telemetry'
$auth = 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("${name}:" + (Get-Content "$dir\collector.secret" -Raw).Trim()))
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'
$logs = @(
    @{ vendor = 'Windows Security'; log = 'Security'; ids = 4624, 4625, 4688, 4768, 4769, 4771, 4720, 4722, 4725, 4726, 4732, 4740 },
    @{ vendor = 'Sysmon'; log = 'Microsoft-Windows-Sysmon/Operational'; ids = 1, 3, 11, 12, 13, 19, 20, 21, 22 }
)
$kinds = @{ 4624 = 'session'; 4625 = 'failure'; 4771 = 'failure'; 4688 = 'process'; 1 = 'process'; 3 = 'connection'; 22 = 'dns'; 12 = 'registry'; 13 = 'registry'; 19 = 'wmi'; 20 = 'wmi'; 21 = 'wmi' }

# An explicit $null: PowerShell 5.1 writes the empty result of a function as {} in JSON, which the SOC refuses.
function First { foreach ($v in $args) { if ($v -and $v -ne '-') { return [string]$v } }; return $null }
function Address($v) { $v = First $v; if ($v) { $v = $v -replace '^::ffff:', ''; if ($v -notin '::1', '127.0.0.1') { return $v } }; return $null }

function Convert-Record($e, $vendor) {
    $raw = $e.ToXml(); $d = @{}
    foreach ($x in ([xml]$raw).Event.EventData.Data) { if ($x.Name) { $d[$x.Name] = $x.'#text' } }
    $user = if ($e.Id -eq 4688) { First $d.SubjectUserName $d.TargetUserName } else { First $d.TargetUserName $d.SubjectUserName $d.User }
    if ($vendor -eq 'Windows Security') {
        # Machine and service sessions are constant noise and carry no user decision.
        if ($user -match '\$(@|$)' -or $user -match '^(SYSTEM|LOCAL SERVICE|NETWORK SERVICE|ANONYMOUS LOGON|DWM-\d+|UMFD-\d+)$') { return }
        if ($e.Id -eq 4624 -and $d.LogonType -in '0', '5') { return }
        if ($e.Id -eq 4769) { $user = $user -replace '@.*$', '' }
    }
    # This collector's own upload would otherwise create one more event for every batch it sends.
    if ($e.Id -eq 3 -and $d.DestinationIp -eq '10.41.20.20' -and $d.DestinationPort -eq '18042' -and $d.Image -like '*\powershell.exe') { return }
    $kind = $kinds[[int]$e.Id]; if (-not $kind) { $kind = 'event' }
    $row = @{
        vendor = $vendor; device = $name; code = [int]$e.Id; kind = $kind; raw_log = $raw
        timestamp_utc = $e.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.ffffffZ')
        user = $user; process = First $d.NewProcessName $d.ProcessName $d.Image
        src_ip = Address (First $d.IpAddress $d.SourceIp); dst_ip = Address $d.DestinationIp
        srcport = First $d.SourcePort $d.IpPort; dstport = First $d.DestinationPort; qname = First $d.QueryName
    }
    if ($e.Id -eq 4769) { $row.service = First $d.ServiceName; $row.etype = First $d.TicketEncryptionType }
    $row
}

function Send($row) {
    $body = [Text.Encoding]::UTF8.GetBytes(($row | ConvertTo-Json -Compress))
    try { Invoke-WebRequest $url -Method Post -Body $body -ContentType 'application/json' -Headers @{ Authorization = $auth } -UseBasicParsing -TimeoutSec 15 | Out-Null; 'sent' }
    catch { if ($_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq 422) { 'quarantined' } else { throw } }
}

do {
    foreach ($l in $logs) {
        $mark = "$dir\state\$($l.vendor -replace ' ', '').txt"
        try {
            $newest = (Get-WinEvent -LogName $l.log -MaxEvents 1).RecordId
            $from = if (Test-Path $mark) { [long](Get-Content $mark) } else { $newest }
            if ($from -gt $newest) { $from = 0 }  # the log was cleared
            $ids = ($l.ids | ForEach-Object { "EventID=$_" }) -join ' or '
            $query = "*[System[EventRecordID>$from and EventRecordID<=$newest and ($ids)]]"
            $sent = 0
            Get-WinEvent -LogName $l.log -FilterXPath $query -Oldest -ErrorAction SilentlyContinue | ForEach-Object {
                $row = Convert-Record $_ $l.vendor
                if ($row) { Send $row | Out-Null; $sent++ }
                Set-Content $mark $_.RecordId
            }
            Set-Content $mark $newest
            if ($sent) { "$(Get-Date -Format s) $($l.vendor) $sent" }
        }
        catch { "$(Get-Date -Format s) $($l.vendor) $($_.Exception.GetType().Name) $($_.Exception.Message)" }
    }
    if (-not $Once) { Start-Sleep 10 }
} until ($Once)
