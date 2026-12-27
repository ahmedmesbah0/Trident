"""Contract, failure-flow and latency probes against the live GRC CT. Run inside CT 4114 with config.env loaded."""
import json, os, ssl, statistics, time, urllib.error, urllib.request, uuid
ctx = ssl.create_default_context(cafile="/opt/grc/tls/grc.crt")
B = os.environ.get("GRC_BASE", "https://10.41.20.30:8443")
fx = json.loads(open("e2e-fixture.json").read())
ASSET = "5f4d9ade-4caa-528d-a289-05ff3a63580b"


def call(path, token=None, body=None, raw=None):
    # call(): API test — بيبعت بيانات منظّمة أو محتوى خام لاختبار رد الخدمة
    h = {"Content-Type": "application/json"}
    if token: h["Authorization"] = "Bearer " + os.environ[token + "_TOKEN"]
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(B + path, data, h, method="POST" if data is not None else "GET")
    t = time.perf_counter()
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=10) as r:
            return r.status, (time.perf_counter() - t) * 1000
    except urllib.error.HTTPError as e:
        return e.code, (time.perf_counter() - t) * 1000


res = []
def check(name, got, want):
    # check(): expected result — بيقارن النتيجة الفعلية بالنتيجة المتوقعة
    ok = got == want if not isinstance(want, tuple) else got in want
    res.append(ok); print(("PASS " if ok else "FAIL ") + f"{name}: {got}" + ("" if ok else f" (wanted {want})"))

lat = [call("/api/v1/assets/profile?asset_id=" + ASSET, "BLUE")[1] for _ in range(100)]
lat.sort(); p95 = lat[94]
check(f"M01-02 profile latency p95 {p95:.1f} ms, max {lat[-1]:.1f} ms (< 500)", p95 < 500, True)
check("M01-02 profile returns required fields", sorted(json.loads(urllib.request.urlopen(urllib.request.Request(B + "/api/v1/assets/profile?asset_id=" + ASSET, headers={"Authorization": "Bearer " + os.environ["BLUE_TOKEN"]}), context=ctx).read()).keys())[:3], ["applicable_standards", "asset_id", "criticality_tier"])
f = dict(fx["finding"], target_asset=ASSET, finding_id=str(uuid.uuid4()))
i = dict(fx["incident"], target_asset=ASSET, incident_id=str(uuid.uuid4()), finding_id=f["finding_id"])
check("M01-04 verified finding accepted", call("/api/v1/findings", "RED", f)[0], 201)
check("E08 duplicate finding is idempotent", call("/api/v1/findings", "RED", f)[0], 200)
check("E08 same id, changed content conflicts", call("/api/v1/findings", "RED", dict(f, verified_poc="fixture://other"))[0], 409)
check("M04-03 unverified finding rejected", call("/api/v1/findings", "RED", dict(f, finding_id=str(uuid.uuid4()), exploit_status="unverified"))[0], 422)
check("E08 reversed chain rejected", call("/api/v1/findings", "RED", dict(f, finding_id=str(uuid.uuid4()), chain_steps=f["chain_steps"][::-1]))[0], 422)
check("E08 malformed JSON rejected (422)", call("/api/v1/findings", "RED", raw=b"{not json")[0], 422)
check("E08 unknown asset rejected", call("/api/v1/findings", "RED", dict(f, finding_id=str(uuid.uuid4()), target_asset="nope"))[0], 422)
check("E08 wrong schema_version rejected", call("/api/v1/findings", "RED", dict(f, finding_id=str(uuid.uuid4()), schema_version="9.9"))[0], 422)
sarif = {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": []}
check("M01-04 SARIF 2.1.0 payload (not implemented, rejected cleanly)", call("/api/v1/findings", "RED", sarif)[0], 422)
check("M01-05 incident accepted", call("/api/v1/incidents", "BLUE", i)[0], 201)
check("E08 incident replay idempotent", call("/api/v1/incidents", "BLUE", i)[0], 200)
check("E08 stale revision rejected", call("/api/v1/incidents", "BLUE", dict(i, revision=0))[0], (409, 422))
check("E08 new revision accepted", call("/api/v1/incidents", "BLUE", dict(i, revision=2, residual_status="recovered"))[0], 201)
check("E08 out-of-order timeline rejected", call("/api/v1/incidents", "BLUE", dict(i, incident_id=str(uuid.uuid4()), detected_at="2026-11-30T00:00:00Z"))[0], 422)
check("E08 inconsistent MTTD rejected", call("/api/v1/incidents", "BLUE", dict(i, incident_id=str(uuid.uuid4()), mttd_sec=999))[0], 422)
check("M01-02 service identity: Blue token cannot post findings", call("/api/v1/findings", "BLUE", dict(f, finding_id=str(uuid.uuid4())))[0], 401)
check("M01-02 service identity: Red token cannot post incidents", call("/api/v1/incidents", "RED", dict(i, incident_id=str(uuid.uuid4())))[0], 401)
check("unauthenticated profile lookup denied", call("/api/v1/assets/profile?asset_id=" + ASSET)[0], 401)
check("unknown asset profile 404", call("/api/v1/assets/profile?asset_id=nope", "BLUE")[0], 404)
raise SystemExit(0 if all(res) else 1)
