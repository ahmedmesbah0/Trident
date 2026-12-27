#!/usr/bin/env bash
# From Git Bash at the repository root. No changes to the running applications.
set -euo pipefail
cd "$(dirname "$0")/../.."
tar --owner=0 --group=0 -cf - demo/exchange.py lab/ct/demo-host.sh red/grc_adapter.py evidence/red-sample/report.json tests/blue.json |
  ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes root@172.16.1.10 'set -eu
    test "$(hostname -s)" = r730xd
    d=$(mktemp -d /tmp/trident-demo.XXXXXXXX)
    trap "rm -rf -- $d" EXIT
    cd "$d"
    tar xf -
    bash lab/ct/demo-host.sh'
