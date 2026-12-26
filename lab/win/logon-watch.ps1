# WS01, through the guest agent. Tries a real domain log-on of one account every two seconds, about 45 seconds long, and prints each change.
# 0 = success, 1331 = the account is disabled. Independent of the SOC, its driver and its probe. Input on stdin: JSON with the labuser password.
# LogonUser asks the domain controller each time. A repeated SMB connection would reuse the open session and prove nothing.
$ErrorActionPreference = 'Continue'
$account = 'ACCOUNT'   # playbook-e2e.sh puts the name here
Add-Type -Namespace Lab -Name Auth -MemberDefinition @'
[DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] public static extern bool LogonUser(string user, string domain, string password, int type, int provider, out System.IntPtr token);
[DllImport("kernel32.dll")] public static extern bool CloseHandle(System.IntPtr handle);
'@   # called directly, so no password appears in a command line
$last = ''
foreach ($i in 1..22) {
    $token = [IntPtr]::Zero
    $code = if ([Lab.Auth]::LogonUser($account, 'TRIDENT', $secret.labuser, 3, 0, [ref]$token)) { [Lab.Auth]::CloseHandle($token) | Out-Null; 0 } else { [Runtime.InteropServices.Marshal]::GetLastWin32Error() }
    if ("$code" -ne $last) { "      real log-on of $account $code from $((Get-Date).ToUniversalTime().ToString('HH:mm:ss'))Z"; $last = "$code" }
    Start-Sleep 2
}
