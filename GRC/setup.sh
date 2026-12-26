#!/bin/bash
# Linux version of setup.ps1. Creates .env and a 90-day development certificate once. Prints no secret.
set -euo pipefail
cd "$(dirname "$0")"
umask 077
[[ -f .env ]] || for k in BLUE_TOKEN RED_TOKEN DB_PASSWORD; do echo "$k=$(openssl rand -hex 32)"; done > .env
if [[ ! -f local/tls/grc.crt ]]; then
    mkdir -p local/tls
    openssl req -x509 -newkey rsa:3072 -nodes -days 90 -subj /CN=trident-grc-api -keyout local/tls/grc.key -out local/tls/grc.crt \
        -addext "subjectAltName=DNS:localhost,DNS:trident-grc-api,IP:127.0.0.1" 2>/dev/null
fi
# The container runs as user 65532 and must read the mounted files. local/ itself stays closed to other users of this machine.
chmod 700 local; chmod 755 local/tls; chmod 644 local/tls/grc.key local/tls/grc.crt
