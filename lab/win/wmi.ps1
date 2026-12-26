# WS01, through the guest agent. Harmless WMI persistence for Sysmon 19, 20 and 21, removed again at once.
# The filter waits for a drive that never appears and the consumer would only write one line to a text file.
$ErrorActionPreference = 'Stop'
$n = 'TRIDENT-selftest'; $ns = 'root\subscription'
(Get-Date).ToUniversalTime().ToString('s') + 'Z'
try {
    $f = Set-WmiInstance -Namespace $ns -Class __EventFilter -Arguments @{ Name = $n; EventNamespace = 'root\cimv2'; QueryLanguage = 'WQL'; Query = "SELECT * FROM __InstanceCreationEvent WITHIN 3600 WHERE TargetInstance ISA 'Win32_LogicalDisk' AND TargetInstance.DeviceID = 'Q:'" }
    $c = Set-WmiInstance -Namespace $ns -Class LogFileEventConsumer -Arguments @{ Name = $n; Filename = 'C:\Windows\Temp\trident-selftest.txt'; Text = 'never written' }
    Set-WmiInstance -Namespace $ns -Class __FilterToConsumerBinding -Arguments @{ Filter = $f; Consumer = $c } | Out-Null
    Start-Sleep 2
}
finally {
    Get-WmiObject -Namespace $ns -Class __FilterToConsumerBinding | Where-Object Filter -like "*$n*" | Remove-WmiObject
    Get-WmiObject -Namespace $ns -Class LogFileEventConsumer -Filter "Name='$n'" | Remove-WmiObject
    Get-WmiObject -Namespace $ns -Class __EventFilter -Filter "Name='$n'" | Remove-WmiObject
}
Start-Sleep 2
Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 19, 20, 21; StartTime = (Get-Date).AddMinutes(-1) } -ErrorAction SilentlyContinue | Group-Object Id | ForEach-Object { "Sysmon $($_.Name): $($_.Count)" }
'left behind: ' + @(Get-WmiObject -Namespace $ns -Class __EventFilter -Filter "Name='$n'").Count
