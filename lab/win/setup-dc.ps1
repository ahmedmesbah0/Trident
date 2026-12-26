# DC01, run twice through the guest agent (once before and once after the promotion reboot). Safe to repeat.
# Input on stdin, never on the command line: JSON with dsrm and labuser passwords.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$domain = 'trident.lab'
if ((Get-CimInstance Win32_ComputerSystem).DomainRole -lt 4) {
    Install-WindowsFeature AD-Domain-Services, DNS, RSAT-AD-PowerShell, GPMC | Out-Null
    Install-ADDSForest -DomainName $domain -DomainNetbiosName TRIDENT -InstallDns -Force -NoRebootOnCompletion `
        -SafeModeAdministratorPassword (ConvertTo-SecureString $secret.dsrm -AsPlainText -Force) -WarningAction SilentlyContinue | Out-Null
    'PROMOTED, reboot needed'
    return
}
Import-Module ActiveDirectory
$root = (Get-ADDomain).DistinguishedName
$ou = "OU=Lab-TestUsers,$root"
if (-not (Get-ADOrganizationalUnit -Filter "Name -eq 'Lab-TestUsers'")) { New-ADOrganizationalUnit Lab-TestUsers -Path $root }
$pw = ConvertTo-SecureString $secret.labuser -AsPlainText -Force
1..20 | ForEach-Object {
    $n = 'labuser{0:00}' -f $_
    if (-not (Get-ADUser -Filter "SamAccountName -eq '$n'")) {
        New-ADUser $n -SamAccountName $n -UserPrincipalName "$n@$domain" -Path $ou -AccountPassword $pw -Enabled $true -Description 'Synthetic lab user'
    }
}
if (-not (Get-ADUser -Filter "SamAccountName -eq 'svc-lab-sql'")) {
    New-ADUser svc-lab-sql -Path $ou -AccountPassword $pw -Enabled $true -Description 'Synthetic service account with an SPN'
    setspn -S MSSQLSvc/sql.trident.lab:1433 svc-lab-sql | Out-Null
}
# Audit policy for every machine in the domain.
$gpo = Get-GPO -Name 'TRIDENT Audit' -ErrorAction SilentlyContinue
if (-not $gpo) { $gpo = New-GPO 'TRIDENT Audit'; $gpo | New-GPLink -Target $root | Out-Null }
$csv = @'
Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value
,System,Audit Logon,{0cce9215-69ae-11d9-bed3-505054503030},Success and Failure,,3
,System,Audit Kerberos Authentication Service,{0cce9242-69ae-11d9-bed3-505054503030},Success and Failure,,3
,System,Audit Kerberos Service Ticket Operations,{0cce9240-69ae-11d9-bed3-505054503030},Success and Failure,,3
,System,Audit Process Creation,{0cce922b-69ae-11d9-bed3-505054503030},Success,,1
,System,Audit User Account Management,{0cce9235-69ae-11d9-bed3-505054503030},Success,,1
'@
$dir = "C:\Windows\SYSVOL\sysvol\$domain\Policies\{$($gpo.Id)}\Machine\Microsoft\Windows NT\Audit"
New-Item -ItemType Directory -Force $dir | Out-Null
[IO.File]::WriteAllText("$dir\audit.csv", ($csv.TrimEnd() + "`n").Replace("`r`n", "`n").Replace("`n", "`r`n"))  # without a final line break the last row is ignored
Set-GPRegistryValue -Guid $gpo.Id -Key 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -ValueName ProcessCreationIncludeCmdLine_Enabled -Type DWord -Value 1 | Out-Null
Set-GPRegistryValue -Guid $gpo.Id -Key 'HKLM\System\CurrentControlSet\Control\Lsa' -ValueName SCENoApplyLegacyAuditPolicy -Type DWord -Value 1 | Out-Null
# The audit client extension has to be listed on the policy object, or audit.csv is ignored.
$ext = '[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}][{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}]'
Set-ADObject "CN={$($gpo.Id)},CN=Policies,CN=System,$root" -Replace @{gPCMachineExtensionNames = $ext }
gpupdate /force /target:computer | Out-Null
w32tm /config /manualpeerlist:"10.41.20.1,0x8" /syncfromflags:manual /reliable:yes /update | Out-Null
Restart-Service w32time
"USERS $((Get-ADUser -SearchBase $ou -Filter *).Count)"
auditpol /get /subcategory:"Logon","Process Creation","Kerberos Service Ticket Operations","Kerberos Authentication Service","User Account Management" /r | Where-Object { $_ } | ConvertFrom-Csv | ForEach-Object { "$($_.Subcategory): $($_.'Inclusion Setting')" }
