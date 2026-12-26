# WS01, through the guest agent. The harmless look-alike of spray.ps1: two people mistype their password once and then log on.
# No rule may open a case for it. Input on stdin: JSON with the labuser password.
$ErrorActionPreference = 'Continue'
$dc = '\\10.41.20.10\IPC$'
Add-Type -Namespace Lab -Name Net -MemberDefinition @'
[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
public struct Res { public int s, t, d, u; public string local, remote, comment, provider; }
[DllImport("mpr.dll", CharSet = CharSet.Unicode)] public static extern int WNetAddConnection2(ref Res r, string password, string user, int flags);
[DllImport("mpr.dll", CharSet = CharSet.Unicode)] public static extern int WNetCancelConnection2(string name, int flags, bool force);
'@
function Try-Logon($user, $password) {
    $r = New-Object Lab.Net+Res; $r.remote = $dc
    $code = [Lab.Net]::WNetAddConnection2([ref]$r, $password, "TRIDENT\$user", 0)
    [Lab.Net]::WNetCancelConnection2($dc, 0, $true) | Out-Null
    "$user $code"
}
(Get-Date).ToUniversalTime().ToString('s') + 'Z'
'labuser01', 'labuser02' | ForEach-Object { Try-Logon $_ 'wrong-password'; Start-Sleep 2; Try-Logon $_ $secret.labuser }
