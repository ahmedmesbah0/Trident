# DC01, through the guest agent. Prepares the disable_user driver and the Kerberoasting self-test. Safe to repeat.
# Input on stdin: JSON with the soar and labuser passwords. Prints the public LDAPS certificate at the end.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Import-Module ActiveDirectory
$root = (Get-ADDomain).DistinguishedName
$users = "OU=Lab-TestUsers,$root"
# LDAP over TLS, so the password of the service account never crosses the network in the clear. The SOC pins this certificate.
$cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object FriendlyName -eq 'TRIDENT LDAPS' | Select-Object -First 1
if (-not $cert) {
    $cert = New-SelfSignedCertificate -DnsName 'dc01.trident.lab' -FriendlyName 'TRIDENT LDAPS' -CertStoreLocation Cert:\LocalMachine\My -KeyLength 2048 `
        -NotAfter (Get-Date).AddYears(1) -KeyUsage DigitalSignature, KeyEncipherment -TextExtension '2.5.29.37={text}1.3.6.1.5.5.7.3.1'
    $store = New-Object Security.Cryptography.X509Certificates.X509Store 'Root', 'LocalMachine'
    $store.Open('ReadWrite'); $store.Add([Security.Cryptography.X509Certificates.X509Certificate2]::new($cert.RawData)); $store.Close()
    $f = New-TemporaryFile
    [IO.File]::WriteAllText($f, "dn:`r`nchangetype: modify`r`nadd: renewServerCertificate`r`nrenewServerCertificate: 1`r`n-`r`n")
    ldifde -i -f $f | Out-Null; Remove-Item $f
}
# The service account may read and write one attribute of the synthetic users. It is in no group and has no other right.
if (-not (Get-ADOrganizationalUnit -Filter "Name -eq 'Lab-Service'")) { New-ADOrganizationalUnit Lab-Service -Path $root }
$pw = ConvertTo-SecureString $secret.soar -AsPlainText -Force
if (-not (Get-ADUser -Filter "SamAccountName -eq 'svc-blue-soar'")) {
    New-ADUser svc-blue-soar -SamAccountName svc-blue-soar -UserPrincipalName svc-blue-soar@trident.lab -Path "OU=Lab-Service,$root" -AccountPassword $pw `
        -Enabled $true -PasswordNeverExpires $true -CannotChangePassword $true -AccountNotDelegated $true -Description 'TRIDENT response worker, disables lab test users'
}
else { Set-ADAccountPassword svc-blue-soar -Reset -NewPassword $pw }
dsacls $users /I:S /G 'TRIDENT\svc-blue-soar:RPWP;userAccountControl;user' | Out-Null
if ($LASTEXITCODE) { throw 'delegation' }
# Two more synthetic service accounts, so that a Kerberoasting run can ask for three different ones.
$lab = ConvertTo-SecureString $secret.labuser -AsPlainText -Force
foreach ($s in @('svc-lab-web', 'HTTP/web.trident.lab'), @('svc-lab-report', 'MSSQLSvc/report.trident.lab:1433')) {
    if (-not (Get-ADUser -Filter "SamAccountName -eq '$($s[0])'")) {
        New-ADUser $s[0] -Path $users -AccountPassword $lab -Enabled $true -Description 'Synthetic service account with an SPN'
        setspn -S $s[1] $s[0] | Out-Null
    }
}
"SPN $((Get-ADUser -SearchBase $users -Filter 'ServicePrincipalName -like "*"').SamAccountName -join ' ')"
"RIGHTS $((Get-Acl "AD:\$users").Access.Where({ $_.IdentityReference -match 'svc-blue-soar' }).ForEach({ "$($_.ActiveDirectoryRights) $($_.InheritanceType)" }) -join '; ')"
"GROUPS $((Get-ADPrincipalGroupMembership svc-blue-soar).Name -join ' ')"
'-----BEGIN CERTIFICATE-----'
[Convert]::ToBase64String($cert.RawData, 'InsertLineBreaks')
'-----END CERTIFICATE-----'
