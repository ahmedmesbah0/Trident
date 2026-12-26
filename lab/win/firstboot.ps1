# First logon on DC01 or WS01. Static lab address, guest agent, no cached install secrets. Everything else runs through the agent.
$ErrorActionPreference = 'Stop'
Start-Transcript C:\trident-firstboot.log | Out-Null
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$net = Get-Content "$here\network.json" -Raw | ConvertFrom-Json
$nic = Get-NetAdapter -Physical | Select-Object -First 1
$nic | Set-NetIPInterface -Dhcp Disabled
# No gateway on purpose: the lab hosts have no way out.
$nic | New-NetIPAddress -IPAddress $net.ip -PrefixLength 24 | Out-Null
$nic | Set-DnsClientServerAddress -ServerAddresses $net.dns
Disable-NetAdapterBinding -Name $nic.Name -ComponentID ms_tcpip6
$virtio = (Get-Volume | Where-Object FileSystemLabel -like 'virtio-win*').DriveLetter + ':'
$os = if ((Get-CimInstance Win32_OperatingSystem).ProductType -eq 1) { 'w10' } else { '2k22' }
pnputil /add-driver "$virtio\vioserial\$os\amd64\vioser.inf" /install
Start-Process msiexec -ArgumentList "/i $virtio\guest-agent\qemu-ga-x86_64.msi /qn /norestart" -Wait
Set-Service QEMU-GA -StartupType Automatic
Start-Service QEMU-GA
# Windows Update would only wait for a network that does not exist.
Set-Service wuauserv -StartupType Disabled
# Microsoft's telemetry scan writes hundreds of registry events a minute and has nowhere to send them.
Get-ScheduledTask -TaskPath '\Microsoft\Windows\Application Experience\' -ErrorAction SilentlyContinue | Disable-ScheduledTask | Out-Null
Remove-Item C:\Windows\Panther\unattend.xml, C:\Windows\Panther\Unattend\unattend.xml, C:\Windows\System32\Sysprep\unattend.xml -Force -ErrorAction SilentlyContinue
$winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Set-ItemProperty $winlogon AutoAdminLogon '0'
Remove-ItemProperty $winlogon DefaultPassword, AutoLogonCount -ErrorAction SilentlyContinue
Stop-Transcript | Out-Null
logoff
