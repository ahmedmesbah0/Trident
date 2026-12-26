#!/bin/bash
# Runs inside CT 4114. Replaces only the GRC application files streamed into /opt/grc/stage.
# Libraries, database and certificate are never touched. Restores the previous files if any check fails.
set -euo pipefail
umask 077
cd /opt/grc
[[ $(hostname -s) == trident-grc && -d stage ]]
files=(app.py console.py domain.py sarif.py knowledge.py rag.py advisor.py assist.py compliance.py resilience.py operations.py ui.html assets.json)
backup=$(mktemp -d /opt/grc/backup.XXXXXX)
for f in "${files[@]}" contracts; do [[ -e $f ]] && cp -a "$f" "$backup/"; done
echo "Previous version saved in $backup"
restore() {
    echo "Verification failed, restoring previous files." >&2
    for f in "${files[@]}"; do if [[ -e $backup/$f ]]; then cp -a "$backup/$f" "$f"; else rm -f "$f"; fi; done
    systemctl restart trident-grc || true
}
trap restore EXIT
for role in ANALYST RISKOWNER CISO AUDITOR; do
    grep -q "^${role}_PASSWORD=" config.env || echo "${role}_PASSWORD=$(openssl rand -hex 16)" >> config.env
done
for f in "${files[@]}"; do install -m 0644 -o grc -g grc "stage/$f" "$f"; done
rm -rf stage
chown grc:grc config.env; chmod 600 config.env
systemctl restart trident-grc
set -a; . ./config.env; set +a
PYTHONPATH=/opt/grc/libs python3 - <<'PY'
import base64, json, os, ssl, time, urllib.error, urllib.request
ctx = ssl.create_default_context(cafile="/opt/grc/tls/grc.crt")
base = "https://10.41.20.30:8443"
def call(path, user=None, secret=None, token=None, body=None, csrf=None):
    req = urllib.request.Request(base + path, method="POST" if body is not None else "GET")
    if user: req.add_header("Authorization", "Basic " + base64.b64encode(f"{user}:{secret}".encode()).decode())
    if token: req.add_header("Authorization", "Bearer " + token)
    if csrf: req.add_header("X-CSRF", csrf)
    if body is not None:
        req.add_header("Content-Type", "application/json"); req.data = json.dumps(body).encode()
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=10) as r: return r.status, json.loads(r.read() or b"null") if "json" in r.headers.get("content-type","") else None
    except urllib.error.HTTPError as e: return e.code, None
for _ in range(40):
    try:
        if call("/health")[0] == 200: break
    except OSError: pass
    time.sleep(1)
else: raise SystemExit("GRC did not become healthy")
ok = lambda cond, text: print(("PASS " if cond else "FAIL ") + text) or cond
results = []
pw = {r: os.environ[r.upper() + "_PASSWORD"] for r in ("analyst", "riskowner", "ciso", "auditor")}
for role, secret in pw.items():
    results.append(ok(call("/", role, secret)[0] == 200, f"{role}: page"))
    for view in ("overview", "risks", "bia", "optimizer", "treatments", "integration", "incidents", "assets", "status", "audit", "kb", "mappings", "gaps", "trace", "policies", "ai-models",
                 "methodology", "threat-model", "sla", "breaches", "aar", "timeline", "recovery-site?budget=25000"):
        results.append(ok(call("/ui/api/" + view, role, secret)[0] == 200, f"{role}: {view}"))
results.append(ok(call("/ui/api/documents", "auditor", pw["auditor"], body={}, csrf="x")[0] == 403, "auditor cannot upload"))
results.append(ok(call("/ui/api/conflicts/1/decision", "analyst", pw["analyst"], body={})[0] == 403, "conflict decision needs CSRF and CISO"))
results.append(ok(call("/ui/api/breaches/x/approve", "analyst", pw["analyst"], body={}, csrf="x")[0] == 403, "only the CISO approves a breach notice"))
results.append(ok(call("/")[0] == 401, "anonymous page denied"))
results.append(ok(call("/ui/api/overview", token=os.environ["BLUE_TOKEN"])[0] == 401, "service token denied on UI"))
results.append(ok(call("/api/v1/incidents", "ciso", pw["ciso"], body={})[0] in (401, 403), "human login denied on exchange API"))
results.append(ok(call("/ui/api/optimizer/run", "analyst", pw["analyst"], body={"budget": 1})[0] == 403, "write without CSRF denied"))
results.append(ok(call("/ui/api/treatments/x/decision", "auditor", pw["auditor"], body={"decision": "approve"}, csrf="x")[0] == 403, "auditor cannot decide"))
results.append(ok(call("/api/v1/assets/profile?asset_id=5f4d9ade-4caa-528d-a289-05ff3a63580b", token=os.environ["BLUE_TOKEN"])[0] == 200, "exchange API still works"))
if not all(results): raise SystemExit("Checks failed")
PY
trap - EXIT
echo "GRC console updated."
