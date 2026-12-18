param([int]$Limit=50, [switch]$Lab)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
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
   if ($Lab) {
     if ($source -in @("Windows Security","Sysmon")) {
       $raw=$_.ToXml()
       $values=@{}
       ([xml]$raw).Event.EventData.Data | ForEach-Object { if ($_.Name) { $values[$_.Name]=$_.'#text' } }
       [pscustomobject]@{
         vendor=$source
         code=$_.Id
         timestamp_utc=$_.TimeCreated.ToUniversalTime().ToString('o')
         user=($values.TargetUserName,$values.User | Where-Object { $_ } | Select-Object -First 1)
         src_ip=($values.IpAddress,$values.SourceIp | Where-Object { $_ } | Select-Object -First 1)
         dst_ip=$values.DestinationIp
         process=($values.NewProcessName,$values.ProcessName,$values.Image | Where-Object { $_ } | Select-Object -First 1)
         raw_log=$raw
       } | ConvertTo-Json -Compress
     }
     return
   }
   [pscustomobject]@{source=$source;code=$_.Id;serial=$_.RecordId;timestamp=$_.TimeCreated.ToUniversalTime().ToString('o')} | ConvertTo-Json -Compress
  }
 } catch { [Console]::Error.WriteLine("$source unavailable ($($_.Exception.GetType().Name))") }
}
