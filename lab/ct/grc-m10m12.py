"""Live checks for M10 to M12, E07 and Word/PDF intake on the GRC CT. Run inside CT 4114 with config.env loaded.
Posts one synthetic incident for LIN01. Every record it writes is labelled synthetic."""
import base64, hashlib, hmac, io, json, os, ssl, sys, urllib.error, urllib.request, uuid, zipfile
from datetime import date, datetime, timedelta, timezone

ctx = ssl.create_default_context(cafile="/opt/grc/tls/grc.crt")
B, res = os.environ.get("GRC_BASE", "https://10.41.20.30:8443"), []
SAMPLES = sys.argv[1]
assets = json.load(open("/opt/grc/assets.json"))
ASSET = next(k for k, a in assets.items() if k == "5f4d9ade-4caa-528d-a289-05ff3a63580b")


def call(path, user=None, body=None, token=None):
    # call(): GRC request — بيبعت طلب اختبار بصلاحيات المستخدم أو الخدمة
    h = {"Content-Type": "application/json"}
    if user:
        pw = os.environ[user.upper() + "_PASSWORD"]
        h["Authorization"] = "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()
        h["X-CSRF"] = hmac.new(pw.encode(), b"csrf:" + user.encode(), "sha256").hexdigest()
    if token:
        h["Authorization"] = "Bearer " + os.environ[token + "_TOKEN"]
    try:
        with urllib.request.urlopen(urllib.request.Request(B + path, json.dumps(body).encode() if body is not None else None, h), context=ctx, timeout=20) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def check(name, cond, extra=""):
    # check(): test result — بيسجّل نتيجة الفحص وبيعرض تفاصيلها
    res.append(bool(cond)); print(("PASS " if cond else "FAIL ") + name + (f" [{extra}]" if extra != "" else ""))


def b64(name):
    # b64(): Base64 sample — بيقرا ملف العينة وبيرمّزه عشان يتبعت مع الطلب
    return base64.b64encode(open(f"{SAMPLES}/{name}", "rb").read()).decode()


# M10-01
s, m = call("/ui/api/methodology", "auditor")
check("M10-01 six methodologies are offered", s == 200 and {x["id"] for x in m["methods"]} == {"NIST-800-30", "ISO-27005", "OCTAVE-ALLEGRO", "CRAMM", "EBIOS", "MEHARI"})
register = {r["id"]: r["residual"] for r in call("/ui/api/risks", "auditor")[1]}
nist = {r["id"]: r["residual"] for r in call("/ui/api/methodology?method=NIST-800-30", "auditor")[1]["rows"]}
check("M10-01 NIST profile equals the risk register", all(abs(register[k] - nist[k]) < 0.011 for k in register))
check("M10-01 every method scores every risk", all(len(call("/ui/api/methodology?method=" + x["id"], "auditor")[1]["rows"]) == len(assets) for x in m["methods"]))
check("M10-01 auditor cannot change it", call("/ui/api/methodology", "auditor", {"method": "EBIOS", "reason": "x"})[0] == 403)
check("M10-01 bad parameters refused", call("/ui/api/methodology", "analyst", {"method": "EBIOS", "reason": "x", "params": {"bands": [9, 1, 2]}})[0] == 422)
check("M10-01 selection is recorded", call("/ui/api/methodology", "analyst", {"method": "ISO-27005", "reason": "Synthetic check"})[0] == 200 and call("/ui/api/methodology", "auditor")[1]["active"]["method"] == "ISO-27005")
call("/ui/api/methodology", "analyst", {"method": m["active"]["method"], "params": m["active"]["params"], "reason": "Restore after synthetic check"})
check("M10-01 previous choice restored", call("/ui/api/methodology", "auditor")[1]["active"]["method"] == m["active"]["method"])

# M10-02
s, t = call("/ui/api/threat-model", "auditor")
check("M10-02 single points of failure found", s == 200 and any(x["role"] == "gateway" for x in t["spof"]), len(t["spof"]))
check("M10-02 STRIDE covers all six categories", len({x["category"] for x in t["threats"]}) == 6)
guess = next(x for x in t["threats"] if not x["evidence"])
check("M10-02 analyst review is stored", call("/ui/api/threat-model/review", "analyst", {"threat_id": guess["id"], "decision": "relevant", "note": "Synthetic review"})[0] == 200)
proof = next((x for x in t["threats"] if x["evidence"]), None)
check("M10-02 a verified threat cannot be dismissed", proof and call("/ui/api/threat-model/review", "analyst", {"threat_id": proof["id"], "decision": "not relevant", "note": "x"})[0] == 409)

# M12-01, M12-02
plan = dict(mtd=4, rto=3, wrt=1, rpo=1, rpo_limit=1, unit="hours")
check("M12-01 RTO + WRT = MTD is accepted", call("/ui/api/bia/validate", "analyst", plan)[0] == 200)
s, bad = call("/ui/api/bia/validate", "analyst", dict(plan, wrt=1.1))
check("M12-01 one step over MTD is rejected", s == 422, bad["detail"])
check("M12-01 RPO is judged on its own", call("/ui/api/bia/validate", "analyst", dict(plan, rpo=2))[0] == 422)
check("M12-01 negative and text values rejected", all(call("/ui/api/bia/validate", "analyst", dict(plan, rto=v))[0] == 422 for v in (-1, "3", None)))
small, large = (call(f"/ui/api/recovery-site?budget={n}", "auditor")[1]["rows"] for n in (1000, 100000))
check("M12-02 site choice follows MTD and budget", all(r["pick"] is None for r in small) and all(r["pick"] for r in large), sorted({r["pick"] for r in large}))
check("M12-02 bad budget refused", call("/ui/api/recovery-site?budget=-1", "auditor")[0] == 422)
s, sla = call("/ui/api/sla", "analyst", {"name": "sla-sample.txt", "asset_id": ASSET, "content_b64": b64("sla-sample.txt")})
check("M12-02 SLA audit flags vague, weak and missing clauses", s == 200 and all(sla["counts"][k] > 0 for k in ("Vague", "Weak position", "Missing", "Conflict with BIA")), sla.get("counts"))

# M08-02 with an ordinary browser-made PDF and a Word file
s, up = call("/ui/api/documents", "analyst", {"name": "regulation-sample.pdf", "framework": "SYN-" + uuid.uuid4().hex[:6].upper(), "content_b64": b64("regulation-sample.pdf")})
check("M08-02 browser-made PDF parsed", s == 200 and up["clauses"] == 7 and len(up["sha256"]) == 64, up)
w = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
doc, tag = io.BytesIO(), "SYN-" + uuid.uuid4().hex[:6].upper()
with zipfile.ZipFile(doc, "w") as z:
    z.writestr("word/document.xml", f"<w:document {w}><w:body>" + "".join(f"<w:p><w:r><w:t>{x}</w:t></w:r></w:p>" for x in open(f"{SAMPLES}/regulation-sample.txt").read().splitlines() if x) + "</w:body></w:document>")
s, up = call("/ui/api/documents", "analyst", {"name": "regulation-sample.docx", "framework": tag, "content_b64": base64.b64encode(doc.getvalue()).decode()})
check("M08-02 Word file parsed", s == 200 and up["clauses"] == 7)
fix = {"clause_id": f"{tag}:Article 4", "decision": "correct", "text": "The entity shall notify the Authority of a personal data breach within 48 hours of becoming aware."}
check("PRD-01 analyst corrects a clause", call("/ui/api/clauses/review", "analyst", fix)[0] == 200)
hit = next(h for h in call(f"/ui/api/kb?fw={tag}", "auditor")[1]["hits"] if h["ref"] == "Article 4")
check("PRD-01 corrected limit is used", hit["params"]["breach_notify_hours"][1] == 48 and hit["review"] == "corrected")
check("PRD-01 analyst rejects a clause", call("/ui/api/clauses/review", "analyst", {"clause_id": f"{tag}:Article 7", "decision": "reject"})[0] == 200
      and not any(h["ref"] == "Article 7" for h in call(f"/ui/api/kb?fw={tag}", "auditor")[1]["hits"]))
check("PRD-01 seed clauses cannot be edited", call("/ui/api/clauses/review", "analyst", {"clause_id": "GDPR:Art. 33", "decision": "reject"})[0] == 404)

# M12-03, M12-04, E07-01 on one synthetic incident
now = datetime.now(timezone.utc).replace(microsecond=0)
at = [now - timedelta(minutes=x) for x in (90, 80, 10, 5)]
iid = str(uuid.uuid4())
inc = json.load(open(f"{SAMPLES}/e2e-fixture.json"))["incident"]
inc.update(incident_id=iid, revision=1, target_asset=ASSET, finding_id=None, started_at=at[0].isoformat(), detected_at=at[1].isoformat(), contained_at=at[2].isoformat(),
           recovered_at=at[3].isoformat(), mttd_sec=600.0, mttc_sec=4200.0, mttr_sec=4500.0)
s, out = call("/api/v1/incidents", token="BLUE", body=inc)
check("synthetic incident accepted", s == 201, "" if s == 201 else out)
new = dict(incident_id=iid, aware_at=at[1].isoformat(), regimes=["GDPR", "PDPL"], data_note="Synthetic customer names")
check("M12-03 future awareness refused", call("/ui/api/breaches", "analyst", dict(new, aware_at=(now + timedelta(hours=1)).isoformat()))[0] == 422)
s, case = call("/ui/api/breaches", "analyst", new)
check("M12-03 clock starts", s == 200)
check("M12-03 one case per incident", call("/ui/api/breaches", "analyst", new)[0] == 409)
mine = lambda: next(c for c in call("/ui/api/breaches", "auditor")[1]["cases"] if c["id"] == case["id"])
c = mine()
gdpr = next(k for k in c["clock"] if k["id"] == "GDPR-33")
check("M12-03 72 h from awareness", 0 <= 72 * 3600 - 80 * 60 - gdpr["seconds_left"] < 120, gdpr["seconds_left"])
check("M12-03 draft and CSIRT escalation shown", c["draft"].startswith("DRAFT - NOT SENT") and "CISO" in c["called"])
sent = f"/ui/api/breaches/{case['id']}/sent"
check("M12-03 nothing can be recorded before approval", call(sent, "analyst", {"duty": "GDPR-33"})[0] == 409)
check("M12-03 analyst cannot approve", call(f"/ui/api/breaches/{case['id']}/approve", "analyst", {"note": "x"})[0] == 403)
check("M12-03 CISO approves with a rationale", call(f"/ui/api/breaches/{case['id']}/approve", "ciso", {"note": ""})[0] == 422 and call(f"/ui/api/breaches/{case['id']}/approve", "ciso", {"note": "Synthetic approval"})[0] == 200)
check("M12-03 subjects wait for the authority", call(sent, "analyst", {"duty": "PDPL-SUBJECT"})[0] == 409)
check("M12-03 notice recorded once", [call(sent, "analyst", {"duty": "PDPL-CENTER"})[0] for _ in "ab"] == [200, 409] and next(k for k in mine()["clock"] if k["id"] == "PDPL-SUBJECT")["due"])
a = next(x for x in call("/ui/api/aar", "auditor")[1] if x["aar"]["incident_id"] == iid)
check("M12-04 response times scored against targets", [x["state"] for x in a["levels"]] == ["Met", "Missed", "Met"], [(x["metric"], x["state"]) for x in a["levels"]])
check("M12-04 policy updates suggested", len(a["recommendations"]) >= 2 and all(x["control_name"] for x in a["recommendations"]))
form = dict(revision=1, root_cause="Synthetic root cause", lessons="Synthetic lesson")
check("M12-04 analyst cannot sign, CISO can, once", [call(f"/ui/api/aar/{iid}/signoff", u, form)[0] for u in ("analyst", "ciso", "ciso")] == [403, 200, 409])
steps = call(f"/ui/api/timeline?asset_id={ASSET}", "auditor")[1]["steps"]
have = {x["step"] for x in steps if x["ref"] == iid} | {x["step"] for x in steps if x["step"] in ("Red finding", "Risk update")}
check("E07-01 one trace holds finding, alert, containment, risk and AAR", {"Red finding", "Blue alert", "Containment", "Risk update", "AAR signed"} <= have, sorted(have))

# M11-03
risk = "R-" + ASSET[:8]
exc = dict(risk_id=risk, strategy="policy_exception", rationale="Synthetic exception", control_id="C-VULN", expires_on=(date.today() + timedelta(days=30)).isoformat())
check("M11-03 exception needs an end date and a control", call("/ui/api/treatments", "analyst", dict(exc, expires_on=None))[0] == 422 and call("/ui/api/treatments", "analyst", dict(exc, control_id="NOPE"))[0] == 422)
s, req = call("/ui/api/treatments", "analyst", exc)
check("M11-03 exception is locked", req["status"] == "PENDING_CISO_APPROVAL")
d = f"/ui/api/treatments/{req['id']}/decision"
check("M11-03 only the CISO, with a rationale", [call(d, u, b)[0] for u, b in (("riskowner", {"decision": "reject", "note": "x"}), ("ciso", {"decision": "reject"}), ("ciso", {"decision": "reject", "note": "Synthetic refusal"}))] == [403, 422, 200])
check("E04 audit chain intact", call("/ui/api/audit", "auditor")[1]["chain_ok"])
print(f"{sum(res)}/{len(res)} passed")
sys.exit(0 if all(res) else 1)
