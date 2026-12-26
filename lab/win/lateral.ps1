# WS01, through the guest agent. Blue self-test for T1021 with synthetic accounts only. lab/ct/lateral-test.sh prepares the key and removes it.
# CONTROL  three people log on to the domain controller, at most one new path per account. No case.
# ATTACK   labuser01 goes from WS01 to LIN02 and from there to LIN01 over SSH, two hosts it never used from there.
# Input on stdin: JSON with the labuser password and a throwaway SSH key.
$ErrorActionPreference = 'Continue'
$dc = '\\10.41.20.10\IPC$'
Add-Type -Namespace Lab -Name Net -MemberDefinition @'
[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
public struct Res { public int s, t, d, u; public string local, remote, comment, provider; }
[DllImport("mpr.dll", CharSet = CharSet.Unicode)] public static extern int WNetAddConnection2(ref Res r, string password, string user, int flags);
[DllImport("mpr.dll", CharSet = CharSet.Unicode)] public static extern int WNetCancelConnection2(string name, int flags, bool force);
'@   # called directly, so no password appears in a command line
function Now { (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss') + 'Z' }
"CONTROL $(Now)"
foreach ($user in 'labuser03', 'labuser04', 'labuser05') {
    $r = New-Object Lab.Net+Res; $r.remote = $dc
    "$user to DC01 $([Lab.Net]::WNetAddConnection2([ref]$r, $secret.labuser, "TRIDENT\$user", 0))"
    [Lab.Net]::WNetCancelConnection2($dc, 0, $true) | Out-Null
}
Start-Sleep 15
"ATTACK $(Now)"
$key = "$env:ProgramData\trident-hop.key"
try {
    [IO.File]::WriteAllBytes($key, [Convert]::FromBase64String($secret.hop))
    icacls $key /inheritance:r /grant '*S-1-5-18:F' | Out-Null
    $o = '-o BatchMode=yes -o StrictHostKeyChecking=no -o LogLevel=ERROR'
    $first = "$o -o UserKnownHostsFile=NUL -i $key labuser01@10.41.20.42".Split(' ')
    & "$env:SystemRoot\System32\OpenSSH\ssh.exe" @first "echo labuser01 reached `$(hostname); sleep 2; ssh $o -o UserKnownHostsFile=/dev/null -i .ssh/hop labuser01@10.41.20.41 'echo labuser01 reached `$(hostname)'"
}
finally { Remove-Item $key -Force -ErrorAction SilentlyContinue }
