#!/usr/bin/env bash
# Stage only offline test inputs. No lab credentials or running database.
set -euo pipefail
cd "$(dirname "$0")/../.."
tar --owner=0 --group=0 -cf - blue/*.py blue/*.json blue/*.html tests/*.py tests/blue.json contracts/*.json \
  evaluate_lab.py collect.py freeze.py grc_delivery.py evaluation-*.json lab/ct/syslog-collector.py lab/dataset/plan.{py,json} \
  grc/*.py grc/tests/test_*.py grc/assets.json grc/contracts/*.json grc/samples \
  red/grc_adapter.py red/test_grc_adapter.py evidence/red-sample/report.json demo/exchange.py |
ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes root@172.16.1.10 "pct exec 4110 -- bash -c 'set -eu
test \$(hostname -s) = blue-soc
d=\$(mktemp -d /tmp/trident-tests.XXXXXXXX)
trap \"rm -rf -- \$d\" EXIT
cd \$d
tar xf -
export PYTHONPATH=/opt/trident/libs PYTHONDONTWRITEBYTECODE=1 OPENBLAS_NUM_THREADS=1
py=/opt/trident/runtime/bin/python3
\$py -m unittest discover -s tests
\$py -m unittest discover -s grc/tests
\$py -m unittest discover -s red
\$py -m demo.exchange red --offline'"
