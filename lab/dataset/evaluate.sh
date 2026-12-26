#!/bin/bash
# From the laptop, repo root, after "collect.sh fetch" and "soc.sh close".
# evaluate.sh choose FILE   builds the windows from the dataset store and writes the choice made on validation. Commit FILE.
# evaluate.sh final FILE    reads the committed choice on stdin and writes the held-out result.
set -euo pipefail
host="ssh -i $HOME/.ssh/trident_lab root@172.16.1.10"; mode=${1:?choose or final}; out=${2:?output file}
run() { $host "pct exec 4110 -- bash -c 'cd /opt/trident; set -a; . /opt/trident/config.env; DATABASE_URL=/opt/trident/state/dataset.db; PYTHONPATH=/opt/trident:/opt/trident/libs; PYTHONDONTWRITEBYTECODE=1; $1'"; }
py=/opt/trident/runtime/bin/python3
case $mode in
choose)
    tar -cf - --owner=0 --group=0 -C local/dataset windows.json linux.json network.json windows.log linux.log network.log -C "$PWD/lab/dataset" build.py plan.json -C "$PWD" evaluate_lab.py | run "rm -rf dataset/run; mkdir dataset/run; tar xf - -C dataset/run"
    run "d=dataset/run; $py \$d/build.py \$d/plan.json \$d > \$d/manifest.json; sha256sum \$d/*.json" < /dev/null
    run "$py dataset/run/evaluate_lab.py dataset/run/manifest.json" < /dev/null > "$out"
    ;;
final)
    run "cat > dataset/run/choice.json; $py dataset/run/evaluate_lab.py dataset/run/manifest.json dataset/run/choice.json" > "$out"
    ;;
esac
