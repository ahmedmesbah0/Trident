"""Synthetic end-to-end scenario, run inside the GRC CT: Red finding -> Blue incident -> risk update -> approvals.
Adds clearly synthetic records to the lab database. Prints results only, never credentials."""
import base64, json, os, ssl, urllib.error, urllib.request, uuid

ctx = ssl.create_default_context(cafile="/opt/grc/tls/grc.crt")
BASE = os.environ.get("GRC_BASE", "https://10.41.20.30:8443")
ASSET = "5f4d9ade-4caa-528d-a289-05ff3a63580b"  # lin01
RISK = "R-5f4d9ade"
fixture = json.loads(open("e2e-fixture.json").read())


def call(path, user=None, token=None, body=None):
    # call(): GRC request — بيبعت طلب اختبار بحساب المستخدم أو رمز الخدمة
    headers = {"Content-Type": "application/json"}
    if user:
        pw = os.environ[user.upper() + "_PASSWORD"]
        headers["Authorization"] = "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()
        if body is not None:
            import hmac
            headers["X-CSRF"] = hmac.new(pw.encode(), b"csrf:" + user.encode(), "sha256").hexdigest()
    if token:
        headers["Authorization"] = "Bearer " + os.environ[token + "_TOKEN"]
    req = urllib.request.Request(BASE + path, json.dumps(body).encode() if body is not None else None, headers, method="POST" if body is not None else "GET")
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=15) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, None


def risk():
    # risk(): risk lookup — بيجيب سجل الخطر المطلوب من قائمة المخاطر
    return next(r for r in call("/ui/api/risks", "analyst")[1] if r["id"] == RISK)


def step(text, ok):
    # step(): step result — بيطبع نتيجة الخطوة وبيحفظها مع باقي النتائج
    print(("PASS " if ok else "FAIL ") + text)
    results.append(ok)


results = []
before = risk()
print(f"BEFORE  likelihood={before['likelihood']} effectiveness={before['effectiveness']} residual={before['residual']} ({before['assessment']['residual_band']}) [{before['provenance']}]")
finding = dict(fixture["finding"], target_asset=ASSET, finding_id=str(uuid.uuid4()))
step("Red finding (2-step chain) accepted", call("/api/v1/findings", token="RED", body=finding)[0] == 201)
step("Red finding replay is idempotent", call("/api/v1/findings", token="RED", body=finding)[0] == 200)
mid = risk()
print(f"AFTER RED   likelihood={mid['likelihood']} residual={mid['residual']} ({mid['assessment']['residual_band']}) causes={mid['causes']}")
step("verified chain sets likelihood to 5" + (" and residual rose" if before["likelihood"] < 5 else " (already 5 from earlier runs)"),
     mid["likelihood"] == 5 and (mid["residual"] > before["residual"] if before["likelihood"] < 5 else mid["residual"] >= before["residual"]))
incident = dict(fixture["incident"], target_asset=ASSET, finding_id=finding["finding_id"], incident_id=str(uuid.uuid4()))
step("Blue incident accepted", call("/api/v1/incidents", token="BLUE", body=incident)[0] == 201)
after = risk()
print(f"AFTER BLUE  likelihood={after['likelihood']} effectiveness={after['effectiveness']} residual={after['residual']} ({after['assessment']['residual_band']})")
step("containment gives the one-time +0.15 effectiveness and residual matches the formula",
     abs(after["effectiveness"] - min(0.9, round(0.5 + 0.15, 2))) < 1e-9 and abs(after["residual"] - round(after["inherent"] * (1 - after["effectiveness"]), 2)) < 0.011)
step("assessment carries methodology and inputs", after["assessment"]["methodology_id"] == "PROJECT-NIST800-30-LITE" and "likelihood" in after["assessment"]["inputs"])
aars = [i for i in call("/ui/api/incidents", "auditor")[1] if i["aar"]["incident_id"] == incident["incident_id"]]
step("AAR draft generated with finding verified", bool(aars) and aars[0]["aar"]["finding_verified"] and aars[0]["aar"]["metrics"]["mttd_sec"] == incident["mttd_sec"])
step("risk history recorded both changes", len(call(f"/ui/api/risks/{RISK}/history", "auditor")[1]) >= 2)

code, req = call("/ui/api/treatments", "analyst", body=dict(risk_id=RISK, strategy="accept", rationale="Synthetic scenario: accept residual after containment"))
step("analyst requests risk acceptance", code == 200)
tid = req["id"]
step("risk owner cannot approve an acceptance", call(f"/ui/api/treatments/{tid}/decision", "riskowner", body=dict(decision="approve"))[0] == 403)
step("analyst cannot decide", call(f"/ui/api/treatments/{tid}/decision", "analyst", body=dict(decision="approve"))[0] == 403)
step("acceptance waits in PENDING_CISO_APPROVAL", req["status"] == "PENDING_CISO_APPROVAL")
step("CISO cannot approve without a written rationale", call(f"/ui/api/treatments/{tid}/decision", "ciso", body=dict(decision="approve"))[0] == 422)
step("CISO approves the acceptance", call(f"/ui/api/treatments/{tid}/decision", "ciso", body=dict(decision="approve", note="Synthetic: residual is inside appetite"))[0] == 200)
step("decision cannot be repeated", call(f"/ui/api/treatments/{tid}/decision", "ciso", body=dict(decision="reject"))[0] == 409)
own = call("/ui/api/treatments", "ciso", body=dict(risk_id=RISK, strategy="accept", rationale="Synthetic: self-approval check"))[1]["id"]
step("CISO cannot approve their own request", call(f"/ui/api/treatments/{own}/decision", "ciso", body=dict(decision="approve"))[0] == 403)
step("risk owner can approve a mitigation", call(f"/ui/api/treatments/{call('/ui/api/treatments', 'analyst', body=dict(risk_id=RISK, strategy='mitigate', rationale='Synthetic mitigation'))[1]['id']}/decision", "riskowner", body=dict(decision="approve"))[0] == 200)

code, rec = call("/ui/api/optimizer/run", "analyst", body=dict(budget=60000))
print(f"OPTIMIZER budget=60000 chosen={rec['chosen']} cost={rec['cost']} residual {rec['residual_before']} -> {rec['residual_after']} status={rec['status']}")
step("optimizer respects the budget", code == 200 and rec["cost"] <= 60000 and rec["reduction"] > 0)
step("analyst cannot approve their own recommendation", call(f"/ui/api/recommendations/{rec['id']}/decision", "analyst", body=dict(decision="approve"))[0] == 403)
step("CISO approves the recommendation (record only)", call(f"/ui/api/recommendations/{rec['id']}/decision", "ciso", body=dict(decision="approve"))[0] == 200)

audit = call("/ui/api/audit", "auditor")[1]
actions = {e["action"] for e in audit["events"]}
step("audit chain intact", audit["chain_ok"])
step("audit records approvals, recalculation and optimizer", {"treatment.approved", "risk.recalculated", "optimizer.approved", "optimizer.suggested"} <= actions)
raise SystemExit(0 if all(results) else 1)
