#!/bin/bash
# Runs INSIDE the temporary CT 4199 (Ubuntu 24.04, vmbr0). Collects what GRC needs to embed clauses without internet:
# the ONNX build of BAAI/bge-small-en-v1.5 (MIT licence, 384 numbers), its runtime, and the pgvector package.
set -Eeuo pipefail
export DEBIAN_FRONTEND=noninteractive
echo 'Acquire::ForceIPv4 "true";' > /etc/apt/apt.conf.d/99ipv4
apt-get update -qq
apt-get install -y -qq --no-install-recommends python3-pip curl ca-certificates >/dev/null
rm -rf /build/embed; mkdir -p /build/embed/{vec-libs,model,debs}; cd /build/embed
pip install -q --break-system-packages --no-deps --target vec-libs onnxruntime==1.20.1 numpy==2.2.1 tokenizers==0.21.0
rev=$(curl -4fsSL https://huggingface.co/api/models/BAAI/bge-small-en-v1.5 | python3 -c 'import json,sys;print(json.load(sys.stdin)["sha"])')
for f in onnx/model.onnx tokenizer.json; do curl -4fsSL -o "model/$(basename $f)" "https://huggingface.co/BAAI/bge-small-en-v1.5/resolve/$rev/$f"; done
echo "BAAI/bge-small-en-v1.5@$rev" > model/REVISION
(cd debs && apt-get download -qq postgresql-16-pgvector)
PYTHONPATH=vec-libs python3 -c "import onnxruntime,tokenizers,numpy;s=onnxruntime.InferenceSession('model/model.onnx');print([i.name for i in s.get_inputs()],[o.name for o in s.get_outputs()])"
sha256sum model/* debs/* > SHA256SUMS; cat SHA256SUMS model/REVISION; du -sh /build/embed; echo "EMBED BUILD DONE"
