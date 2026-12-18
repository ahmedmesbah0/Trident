$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
if (!(Test-Path .env)) {
    python -c "import secrets;print(''.join(k+'='+secrets.token_hex(32)+chr(10) for k in ['BLUE_TOKEN','RED_TOKEN','DB_PASSWORD']))" | Set-Content .env -Encoding ascii
    if ($LASTEXITCODE) { throw 'Secret generation failed' }
}
if (!(Test-Path local/tls/grc.crt)) {
    New-Item local/tls -ItemType Directory -Force | Out-Null
    & "C:\Program Files\Git\usr\bin\openssl.exe" req -x509 -newkey rsa:3072 -nodes -days 90 -subj "/CN=trident-grc-api" -addext "subjectAltName=DNS:localhost,DNS:trident-grc-api,IP:127.0.0.1" -keyout local/tls/grc.key -out local/tls/grc.crt
    if ($LASTEXITCODE) { throw 'TLS generation failed' }
}
