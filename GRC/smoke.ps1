$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$config = @{
    cert = [IO.File]::ReadAllText((Resolve-Path local/tls/grc.crt))
    token = [string]((Get-Content .env | Where-Object { $_ -match '^BLUE_TOKEN=' }) -split '=',2)[1]
} | ConvertTo-Json -Compress
("config = " + $config + "`n" + (Get-Content tests/blue.py -Raw)) | docker exec -i trident-lab-blue-1 python -
if ($LASTEXITCODE) { throw 'Blue exchange failed' }

docker compose -f compose.yaml -f compose.blue.yaml run --rm blue-check
if ($LASTEXITCODE) { throw 'Native delivery failed' }
python tests/red.py
if ($LASTEXITCODE) { throw 'Provisional Red test failed' }
