"""Host-side provisional Red contract check. Never executes supplied evidence."""
import json
import ssl
import uuid
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError

root = Path(__file__).resolve().parents[1]
ctx = ssl.create_default_context(cafile=str(root / "local/tls/grc.crt"))
env = dict(line.split("=", 1) for line in (root / ".env").read_text().splitlines() if line)
fixture = json.loads((root.parent / "tests/blue.json").read_text())
finding = dict(fixture["finding"], finding_id=str(uuid.uuid4()))


def send(payload):
    # send(): test submission — بيبعت بيانات الاختبار لخدمة الحوكمة
    req = Request("https://localhost:18443/api/v1/findings", json.dumps(payload).encode(),
                  {"Authorization": "Bearer " + env["RED_TOKEN"], "Content-Type": "application/json"})
    try:
        with urlopen(req, context=ctx, timeout=4) as response:
            return response.status
    except HTTPError as exc:
        return exc.code


assert send(dict(finding, exploit_status="unverified")) == 422
assert send(dict(finding, chain_steps=finding["chain_steps"][::-1])) == 422
assert send(finding) == 201
assert send(finding) == 200
assert send(dict(finding, verified_poc="fixture://changed")) == 409
print("PASS provisional Red JSON, reversed chain, unverified, duplicate and conflict")
