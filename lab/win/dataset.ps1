# WS01, through the guest agent. Runs the logon steps of a dataset plan at their planned second, and does nothing else.
# Harmless and harmful runs go through this same code. Input: C:\Windows\Temp\trident-ds.json, and the labuser password as $secret.labuser.
# Each step prints its real time, so a step that slipped into another minute can be found later.
$dc = '\\10.41.20.10\IPC$'
Add-Type -Namespace Lab -Name Net -MemberDefinition @'
[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
public struct Res { public int s, t, d, u; public string local, remote, comment, provider; }
[DllImport("mpr.dll", CharSet = CharSet.Unicode)] public static extern int WNetAddConnection2(ref Res r, string password, string user, int flags);
[DllImport("mpr.dll", CharSet = CharSet.Unicode)] public static extern int WNetCancelConnection2(string name, int flags, bool force);
'@
$ErrorActionPreference = 'Stop'   # without a clock every step would run at once
$epoch = New-Object DateTime 1970, 1, 1, 0, 0, 0, ([DateTimeKind]::Utc)
function Get-Epoch { ([DateTime]::UtcNow - $epoch).TotalSeconds }
$plan = Get-Content C:\Windows\Temp\trident-ds.json -Raw | ConvertFrom-Json
foreach ($run in $plan.runs) {
    foreach ($step in $run.steps) {
        $wait = $plan.start + 60 * $run.minute + $step[0] - (Get-Epoch)
        if ($wait -gt 0) { Start-Sleep -Milliseconds ([int]($wait * 1000)) }
        $at = Get-Epoch
        $r = New-Object Lab.Net+Res; $r.remote = $dc
        $password = if ($step[2] -eq 'good') { $secret.labuser } else { 'wrong-password' }
        $code = [Lab.Net]::WNetAddConnection2([ref]$r, $password, "TRIDENT\$($step[1])", 0)
        [Lab.Net]::WNetCancelConnection2($dc, 0, $true) | Out-Null
        '{{"run":"{0}","minute":{1},"start":{2:0.000},"end":{3:0.000},"code":{4}}}' -f $run.run, $run.minute, $at, (Get-Epoch), $code | Add-Content C:\Windows\Temp\trident-ds.log -Encoding ascii
    }
}
