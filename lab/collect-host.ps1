$ErrorActionPreference='Stop'
if ($env:COMPUTERNAME -notin @('DC01','WS01')) { throw 'Wrong lab host' }
Set-Location 'C:\Program Files\TRIDENT'
$env:BLUE_COLLECTOR_ID=$env:COMPUTERNAME
$env:BLUE_COLLECTOR_PASSWORD=(Get-Content -Raw .\collector.secret).Trim()
$env:BLUE_CA=(Resolve-Path .\ca.crt).Path
$server=(Get-Content -Raw .\ingest.url).Trim()
& .\.venv\Scripts\python.exe collect.py --server $server --interval 60 --limit 500
exit $LASTEXITCODE
