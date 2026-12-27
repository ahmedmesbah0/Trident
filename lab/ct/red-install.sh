#!/bin/bash
# Run on the workstation. Sets up the live Red Team environment inside CT 4120 (trident-red):
# pushes the red/ code, installs the tools the code uses (a DVWA target via Docker, bound to
# localhost only, and the nuclei scanner), so the agent in red/ can run for real against 127.0.0.1:4280.
#
# Usage: bash lab/ct/red-install.sh
#
# Safety: the lab is the user's own isolated capstone lab. DVWA is deliberately vulnerable, so it is
# published ONLY on 127.0.0.1:4280 inside the container and is never reachable from outside the CT.
# No production system is touched. Synthetic / educational use only.
set -euo pipefail
cd "$(dirname "$0")/../.."
pve=(ssh -i ~/.ssh/trident_lab root@172.16.1.10)
CT=4120

echo "== staging the red/ code into CT $CT:/opt/red =="
tar --owner=0 --group=0 -C red -c \
    contracts.py guard.py executor.py verifier.py planner.py reporter.py \
    export_grc.py grc_adapter.py main.py config.json test_guard.py test_grc_adapter.py |
    "${pve[@]}" "pct exec $CT -- sh -c 'rm -rf /opt/red; mkdir -p /opt/red; tar -x -C /opt/red'"

echo "== running the installer inside CT $CT =="
"${pve[@]}" "pct exec $CT -- bash -s" <<'REMOTE'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

# --- Docker (nesting is on for this CT) + the DVWA target ---------------------
if ! command -v docker >/dev/null 2>&1; then
    apt-get update -qq
    apt-get install -y -qq docker.io curl ca-certificates >/dev/null
    systemctl enable --now docker >/dev/null 2>&1 || true
fi

# DVWA, published on localhost only so nothing outside the container can reach it.
if ! docker ps --format '{{.Names}}' | grep -qx dvwa; then
    docker rm -f dvwa >/dev/null 2>&1 || true
    docker run -d --name dvwa --restart unless-stopped \
        -p 127.0.0.1:4280:80 vulnerables/web-dvwa >/dev/null
fi

# --- nuclei scanner (official release binary, fetched inside the CT) ----------
# Retried: the GitHub API is sometimes rate-limited, so we fall back to a known-good version.
if ! command -v nuclei >/dev/null 2>&1; then
    command -v unzip >/dev/null 2>&1 || apt-get install -y -qq unzip >/dev/null
    arch=$(dpkg --print-architecture)   # amd64 / arm64
    case "$arch" in amd64) na=linux_amd64;; arm64) na=linux_arm64;; *) na=linux_amd64;; esac
    # `|| true`: under `set -euo pipefail` a failed API call (grep finding nothing) must
    # not abort the script — we fall back to a pinned version instead.
    ver=$( (curl -fsSL https://api.github.com/repos/projectdiscovery/nuclei/releases/latest 2>/dev/null \
          | grep -oE '"tag_name": *"v[0-9.]+"' | grep -oE '[0-9.]+' | head -1) || true )
    ver=${ver:-3.11.1}
    tmp=$(mktemp -d)
    for v in "$ver" 3.11.1; do
        url="https://github.com/projectdiscovery/nuclei/releases/download/v${v}/nuclei_${v}_${na}.zip"
        if curl -fsSL "$url" -o "$tmp/n.zip" && (cd "$tmp" && unzip -oq n.zip) && [ -f "$tmp/nuclei" ]; then
            install -m 0755 "$tmp/nuclei" /usr/local/bin/nuclei
            break
        fi
    done
    rm -rf "$tmp"
    command -v nuclei >/dev/null 2>&1 && nuclei -update-templates -silent >/dev/null 2>&1 || true
fi
command -v nuclei >/dev/null 2>&1 || echo "WARNING: nuclei not installed (install it manually); the web_probe chain still works without it."

# --- a python venv for the agent (httpx is optional; the code uses the stdlib) ---
command -v python3 >/dev/null 2>&1 || apt-get install -y -qq python3 >/dev/null

echo "== waiting for DVWA to answer on 127.0.0.1:4280 =="
for _ in $(seq 60); do
    code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:4280/login.php || true)
    [ "$code" = "200" ] && break
    sleep 2
done

# --- initialize DVWA so the web_probe chain has a real, logged-in target ------
# Create/reset the database, log in as admin/password, set security to low.
# Idempotent: safe to re-run. Without this, the probes hit a 302 redirect to login.
B=http://127.0.0.1:4280
cj=$(mktemp)
_tok() { curl -s -b "$cj" -c "$cj" "$B/$1" | grep user_token | grep -oE '[0-9a-f]{32}' | head -1; }
curl -s -b "$cj" -c "$cj" --data-urlencode "create_db=Create / Reset Database" \
     --data-urlencode "user_token=$(_tok setup.php)" "$B/setup.php" -o /dev/null || true
curl -s -b "$cj" -c "$cj" --data-urlencode "username=admin" --data-urlencode "password=password" \
     --data-urlencode "Login=Login" --data-urlencode "user_token=$(_tok login.php)" \
     "$B/login.php" -o /dev/null || true
curl -s -b "$cj" -c "$cj" --data-urlencode "security=low" --data-urlencode "seclev_submit=Submit" \
     --data-urlencode "user_token=$(_tok security.php)" "$B/security.php" -o /dev/null || true
dvwa_ready=$(curl -s -b "$cj" -o /dev/null -w '%{http_code}' "$B/vulnerabilities/sqli/")
rm -f "$cj"

echo "---- status ----"
echo "nuclei : $(command -v nuclei && nuclei -version 2>&1 | head -1)"
echo "docker : $(docker --version)"
echo "dvwa   : container=$(docker inspect -f '{{.State.Status}}' dvwa 2>/dev/null) http=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:4280/login.php)"
echo "red    : $(ls /opt/red | tr '\n' ' ')"
echo "dvwa-init: sqli page http=${dvwa_ready} (200 means DB created, logged in, security low)"
echo "Target for the agent: http://127.0.0.1:4280  (DVWA, admin/password, security low)."
REMOTE
echo "== done. To run the agent live:  bash lab/ct/red-run.sh =="
