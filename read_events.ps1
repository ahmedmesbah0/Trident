param([int]$Limit=50)
# Export only numeric metadata. No message, account, SID or machine name.
$channels = @{
 'Windows Security'='Security'
 'Windows Defender'='Microsoft-Windows-Windows Defender/Operational'
 'Windows Firewall'='Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'
 'Sysmon'='Microsoft-Windows-Sysmon/Operational'
}
foreach ($source in $channels.Keys) {
 try {
  Get-WinEvent -LogName $channels[$source] -MaxEvents $Limit -ErrorAction Stop | ForEach-Object {
   [pscustomobject]@{source=$source;code=$_.Id;serial=$_.RecordId;timestamp=$_.TimeCreated.ToUniversalTime().ToString('o')} | ConvertTo-Json -Compress
  }
 } catch { [Console]::Error.WriteLine("$source unavailable ($($_.Exception.GetType().Name))") }
}
