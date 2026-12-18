param([switch]$CheckOnly)
$ErrorActionPreference = "Stop"
$root = (Resolve-Path "$PSScriptRoot/../..").Path
$files = @("blue/web.py","blue/overview.py","blue/overview.html","evaluation-v2.json","lab/ct/update-dashboard.sh")
$script = @'
set -euo pipefail
test "$(hostname -s)" = r730xd
test "$(pct exec 4110 -- hostname -s </dev/null)" = blue-soc
umask 077
tmp=$(mktemp -d)
trap 'rm -f "$tmp"/{web.py,overview.py,overview.html,evaluation-v2.json,update-dashboard.sh,SHA256SUMS}; rmdir "$tmp"' EXIT
cd "$tmp"
'@
$manifest = @()
foreach ($file in $files) {
    $name = Split-Path $file -Leaf
    $bytes = [IO.File]::ReadAllBytes("$root/$file")
    if ($name.EndsWith(".sh")) {
        $bytes = [Text.Encoding]::UTF8.GetBytes([Text.Encoding]::UTF8.GetString($bytes).Replace("`r",""))
    }
    $digest = [Security.Cryptography.SHA256]::Create().ComputeHash($bytes)
    $manifest += ([BitConverter]::ToString($digest).Replace("-","").ToLowerInvariant() + "  $name")
    $script += "`nbase64 -d > $name <<'END_FILE'`n" + [Convert]::ToBase64String($bytes) + "`nEND_FILE`n"
}
$script += "cat > SHA256SUMS <<'HASHES'`n" + ($manifest -join "`n") + "`nHASHES`n"
$script += @'
sha256sum -c SHA256SUMS
stage=$(pct exec 4110 -- mktemp -d /opt/trident/dashboard-stage.XXXXXX </dev/null)
[[ $stage == /opt/trident/dashboard-stage.* ]]
for file in web.py overview.py overview.html evaluation-v2.json update-dashboard.sh SHA256SUMS; do
    pct push 4110 "$tmp/$file" "$stage/$file" --perms 0600 </dev/null
done
pct exec 4110 -- systemd-run --wait --collect --pipe --unit=trident-dashboard-update /bin/bash "$stage/update-dashboard.sh" </dev/null
'@
if ($CheckOnly) {
    $script
    exit 0
}
$script.Replace("`r","") | ssh.exe -T -o ServerAliveInterval=15 root@172.16.1.10 'tr -d ''\015'' | bash -s'
exit $LASTEXITCODE
