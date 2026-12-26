# WS01, through the guest agent. Blue self-test for T1110.003 against synthetic accounts only.
# One wrong password for six users over the network, then one correct logon. Input on stdin: JSON with the labuser password.
$ErrorActionPreference = 'Continue'
$dc = '\\10.41.20.10\IPC$'   # an address, not a name, so the logon is NTLM and the domain controller records 4625 with the source
Add-Type -Namespace Lab -Name Net -MemberDefinition @'
[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
public struct Res { public int s, t, d, u; public string local, remote, comment, provider; }
[DllImport("mpr.dll", CharSet = CharSet.Unicode)] public static extern int WNetAddConnection2(ref Res r, string password, string user, int flags);
[DllImport("mpr.dll", CharSet = CharSet.Unicode)] public static extern int WNetCancelConnection2(string name, int flags, bool force);
'@   # called directly, so no password appears in a command line
function Try-Logon($user, $password) {
    $r = New-Object Lab.Net+Res; $r.remote = $dc
    $code = [Lab.Net]::WNetAddConnection2([ref]$r, $password, "TRIDENT\$user", 0)
    [Lab.Net]::WNetCancelConnection2($dc, 0, $true) | Out-Null
    "$user $code"
}
(Get-Date).ToUniversalTime().ToString('s') + 'Z'
11..16 | ForEach-Object { Try-Logon ('labuser{0:00}' -f $_) 'wrong-password' }   # 1326 = bad password
Start-Sleep 2
Try-Logon 'labuser16' $secret.labuser   # 0 = success
