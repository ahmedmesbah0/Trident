#!/bin/bash
# Builds and tests every Docker file of the repo on a machine made for it. Run from the repo root.
#   TRIDENT_DISPOSABLE=yes bash lab/docker-check.sh build    needs the Internet, once
#   TRIDENT_DISPOSABLE=yes bash lab/docker-check.sh test     needs no network
# It deletes the project's Docker volumes and local settings before and after, so it refuses to run without that variable.
set -euo pipefail
[[ ${TRIDENT_DISPOSABLE:-} == yes ]] || { echo "This deletes the Docker data of the project. Use a disposable machine."; exit 1; }
export SOC_IP=127.0.0.1 SYNTHETIC_LAB=yes COMPOSE_PROGRESS=quiet
fixture="docker compose -f compose.yaml"
lab="docker compose -f compose.lab.yaml -f compose.ingest.yaml"
grc="docker compose -f GRC/compose.yaml -f GRC/compose.blue.yaml --project-directory GRC --env-file GRC/.env"
py=.venv/bin/python

clean() {
    [[ -f GRC/.env ]] && $grc down -v --remove-orphans || true
    [[ -f .env ]] && { $lab down -v --remove-orphans; $fixture down -v --remove-orphans; } || true
}
unit() { # folder, compose command...: the folder's unit tests with the Python and packages of the image
    local dir=$1; shift
    "$@" run --rm --no-deps -T -v "$PWD:/repo:ro" -w "/repo/$dir" -e DATABASE_URL=/tmp/unit.db -e MODE= -e PYTHONDONTWRITEBYTECODE=1 \
        "$svc" python -W ignore -m unittest discover -s tests 2>&1 | tail -n 4 | grep -v '^$'
}

case ${1:-} in
build)
    clean; rm -rf .env GRC/.env local/tls GRC/local
    [[ -x $py ]] || { python3 -m venv .venv; .venv/bin/pip install -q -r requirements-local.txt; }
    $py setup_lab.py > /dev/null
    bash GRC/setup.sh
    mkdir -p local/tls
    openssl req -x509 -newkey rsa:3072 -nodes -days 90 -subj /CN=soc -addext "subjectAltName=IP:127.0.0.1" -keyout local/tls/soc.key -out local/tls/soc.crt 2>/dev/null
    chmod 700 local; chmod 755 local/tls; chmod 644 local/tls/*
    $fixture build & a=$!; $grc build grc & b=$!
    wait $a; wait $b
    $lab build
    $fixture pull -q db; $grc pull -q store
    docker images --format '{{.Repository}}:{{.Tag}} {{.Size}}' | sort
    ;;
test)
    trap clean EXIT
    echo "== 1 standalone Blue: compose.yaml"
    $fixture up -d --no-build --wait
    svc=blue unit . $fixture
    $py smoke.py > /tmp/smoke.json; echo "PASS smoke.py: profile, finding, incident, three alerts"
    $py verify_lab.py; echo "PASS verify_lab.py: block and isolate, checked from outside, restored"
    $fixture down -v
    echo "== 2 lab mode with ingest over TLS: compose.lab.yaml and compose.ingest.yaml"
    $lab up -d --no-build --wait
    CHECK_TLS=1 INGEST_URL=https://127.0.0.1:18042 BLUE_CA=local/tls/soc.crt $py smoke_lab.py; echo "PASS smoke_lab.py"
    echo "== 3 GRC next to it: GRC/compose.yaml and GRC/compose.blue.yaml"
    $grc up -d --no-build --wait
    svc=grc unit GRC $grc
    { printf 'config = '; $py -c 'import json; print(json.dumps(dict(cert=open("GRC/local/tls/grc.crt").read(), token=dict(l.strip().split("=", 1) for l in open("GRC/.env"))["BLUE_TOKEN"])))'
      cat GRC/tests/blue.py; } | $lab exec -T blue python -
    $grc run --rm -T blue-check
    $py GRC/tests/red.py
    echo "ALL PASSED"
    ;;
*) echo "build or test"; exit 1 ;;
esac
