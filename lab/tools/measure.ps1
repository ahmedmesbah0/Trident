param([Parameter(Mandatory)][ValidateSet("before","after")][string]$Phase)
if ($env:COMPUTERNAME -ne "WS01") { throw "WS01 only" }
Get-Counter -Counter '\Processor(_Total)\% Processor Time','\Memory\Available MBytes' -SampleInterval 1 -MaxSamples 60 |
 ForEach-Object {
   [pscustomobject]@{utc=$_.Timestamp.ToUniversalTime().ToString('o');phase=$Phase;cpu_pct=$_.CounterSamples[0].CookedValue;available_mb=$_.CounterSamples[1].CookedValue}
 } | Export-Csv -NoTypeInformation -Path "WS01-$Phase.csv" -NoClobber
