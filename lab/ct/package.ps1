$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot/../..").Path
$dest = "$root/local/trident-ct"
New-Item -ItemType Directory -Force $dest | Out-Null
foreach ($file in 'soc.tgz','agent.tgz') {
    Copy-Item -LiteralPath "$root/local/ct/$file" -Destination $dest
}
foreach ($file in 'deploy.sh','install.sh') {
    $content = [IO.File]::ReadAllText("$PSScriptRoot/$file").Replace("`r`n","`n")
    [IO.File]::WriteAllText("$dest/$file",$content,[Text.UTF8Encoding]::new($false))
}
$manifest = foreach ($file in 'soc.tgz','agent.tgz','install.sh','deploy.sh') {
    (Get-FileHash -Algorithm SHA256 "$dest/$file").Hash.ToLowerInvariant() + "  $file"
}
[IO.File]::WriteAllText("$dest/SHA256SUMS",($manifest -join "`n") + "`n",[Text.UTF8Encoding]::new($false))
