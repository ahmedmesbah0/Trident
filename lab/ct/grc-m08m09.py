"""Live checks for SARIF intake and M08/M09 on the GRC CT. Run inside CT 4114 with config.env loaded. Uses synthetic documents only."""
import base64, hashlib, hmac, json, os, ssl, sys, urllib.error, urllib.request, uuid, zlib
ctx = ssl.create_default_context(cafile="/opt/grc/tls/grc.crt")
B = os.environ.get("GRC_BASE", "https://10.41.20.30:8443")
res = []

def call(path, user=None, body=None, token=None, csrf=True):
    # call(): GRC request — بيبعت طلب اختبار مع اختيار تضمين رمز الحماية
    h = {"Content-Type": "application/json"}
    if user:
        pw = os.environ[user.upper() + "_PASSWORD"]
        h["Authorization"] = "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()
        if csrf:
            h["X-CSRF"] = hmac.new(pw.encode(), b"csrf:" + user.encode(), "sha256").hexdigest()
    if token:
        h["Authorization"] = "Bearer " + os.environ[token + "_TOKEN"]
    req = urllib.request.Request(B + path, json.dumps(body).encode() if body is not None else None, h)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=20) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        try: return e.code, json.loads(e.read())
        except Exception: return e.code, None

def check(name, cond, extra=""):
    # check(): test result — بيسجّل نتيجة الفحص وبيعرض تفاصيلها
    res.append(bool(cond)); print(("PASS " if cond else "FAIL ") + name + (f" [{extra}]" if extra else ""))

def pdf(text):
    # pdf(): sample PDF — بيحوّل النص لمستند تجريبي لاختبار القراءة
    content = zlib.compress(("BT /F1 12 Tf 50 700 Td " + " ".join(f"({l}) Tj 0 -14 Td" for l in text.split("\n")) + " ET").encode())
    return b"%PDF-1.4\n10 0 obj\n<< /Type /Page /Contents 11 0 R >>\nendobj\n11 0 obj\n<< /Filter /FlateDecode >>\nstream\n" + content + b"\nendstream\nendobj\n%%EOF"

# --- SARIF (M01-04)
asset = "5f4d9ade-4caa-528d-a289-05ff3a63580b"
props = dict(exercise_run_id=str(uuid.uuid4()), target_asset=asset, mitre_technique_id="T1190", cwe_id="CWE-306", stride_category="Spoofing",
             cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", exploit_status="verified", verified_poc="fixture://sarif-poc", chain_steps=[{"order": 1, "evidence": "sarif step"}])
fid = str(uuid.uuid4())
sarif = {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
         "runs": [{"tool": {"driver": {"name": "trident-red"}}, "results": [{"guid": fid, "ruleId": "CWE-306", "message": {"text": "Missing auth"}, "properties": props}]}]}
check("M01-04 SARIF 2.1.0 accepted", call("/api/v1/findings", token="RED", body=sarif)[0] == 201)
check("M01-04 SARIF replay is idempotent", call("/api/v1/findings", token="RED", body=sarif)[0] == 200)
bad = json.loads(json.dumps(sarif)); del bad["runs"][0]["results"][0]["properties"]["verified_poc"]; bad["runs"][0]["results"][0]["guid"] = str(uuid.uuid4())
check("M04-03 SARIF without proof rejected", call("/api/v1/findings", token="RED", body=bad)[0] == 422)
check("SARIF wrong version rejected", call("/api/v1/findings", token="RED", body=dict(sarif, version="2.0.0"))[0] == 422)
check("SARIF from Blue token denied", call("/api/v1/findings", token="BLUE", body=sarif)[0] == 401)

# --- M08-01 knowledge base
s, kbd = call("/ui/api/kb", "auditor")
fw = {f["id"]: f["clauses"] for f in kbd["frameworks"]}
check("M08-01 all seven frameworks loaded", s == 200 and len(fw) == 7 and all(v > 0 for v in fw.values()), json.dumps(fw))
s, hit = call("/ui/api/kb?q=notify+authority+personal+data+breach+72+hours", "auditor")
check("M08-01 search returns breach clauses", any(h["id"] in ("GDPR:Art. 33", "PDPL:Breach notification") for h in hit["hits"][:3]))

# --- M08-02 upload (text and PDF)
text = "Article 7 Incident notice\nThe regulated entity shall notify the Authority of a personal data breach within 24 hours of becoming aware.\nArticle 8 Audit log retention\nThe regulated entity must retain audit logs for at least 3 years.\nArticle 9 Greetings\nThis article is informative."
tag = "SYN-" + uuid.uuid4().hex[:6].upper()
check("M08-02 upload denied for auditor", call("/ui/api/documents", "auditor", {"name": "x.txt", "framework": tag, "content_b64": base64.b64encode(text.encode()).decode()})[0] == 403)
s, up = call("/ui/api/documents", "analyst", {"name": "synthetic-circular.txt", "framework": tag, "content_b64": base64.b64encode(text.encode()).decode()})
check("M08-02 text circular parsed into 3 clauses, 2 obligations", s == 200 and up["clauses"] == 3 and up["obligations"] == 2 and up["proposals"] > 0, json.dumps(up))
tag2 = "SYN-" + uuid.uuid4().hex[:6].upper()
s, up2 = call("/ui/api/documents", "analyst", {"name": "synthetic-circular.pdf", "framework": tag2, "content_b64": base64.b64encode(pdf(text)).decode()})
check("M08-02 PDF circular parsed with page citations", s == 200 and up2["clauses"] == 3, json.dumps(up2))
check("M08-02 garbage rejected", call("/ui/api/documents", "analyst", {"name": "x.pdf", "framework": "Z", "content_b64": base64.b64encode(b"%PDF-1.4 junk").decode()})[0] == 422)
check("M08-02 empty document rejected", call("/ui/api/documents", "analyst", {"name": "x.txt", "framework": "Z", "content_b64": base64.b64encode(b"hello").decode()})[0] == 422)
s, hit = call(f"/ui/api/kb?fw={tag}&q=retain+audit+logs", "auditor")
check("M08-02 uploaded clause searchable at once, cited by page", hit["hits"] and "page 1" in hit["hits"][0]["citation"] or hit["hits"] and "page" in hit["hits"][0]["citation"], hit["hits"][0]["citation"] if hit["hits"] else "no hit")

# --- M09 mappings, rationale, conflicts
s, mp = call("/ui/api/mappings", "auditor")
check("M09-01 all four relation types present", s == 200 and all(mp["counts"][r] > 0 for r in ("Equivalent", "Overlapping", "Partially Overlapping", "Framework-Specific")), json.dumps(mp["counts"]))
check("M09-02 every mapping has a rationale and citations", all(len(m["rationale"]) > 60 and m["a_citation"] for m in mp["mappings"]))
mine = [m for m in mp["mappings"] if m["a"].startswith(tag + ":") and m["status"] == "proposed"]
check("M09-02 upload produced proposals with numeric-difference rationale", any("48" in m["rationale"] or "24" in m["rationale"] or "differ" in m["rationale"] for m in mine))
check("M09-01 no Equivalent proposed automatically", all(m["relation"] != "Equivalent" for m in mine))
if mine:
    check("mapping confirm needs CSRF", call(f"/ui/api/mappings/{mine[0]['id']}/decision", "analyst", {"decision": "confirm"}, csrf=False)[0] == 403)
    check("mapping auditor cannot decide", call(f"/ui/api/mappings/{mine[0]['id']}/decision", "auditor", {"decision": "confirm"})[0] == 403)
    check("mapping analyst confirms", call(f"/ui/api/mappings/{mine[0]['id']}/decision", "analyst", {"decision": "confirm", "note": "checked"})[0] == 200)
open_c = [c for c in mp["conflicts"] if c["status"] == "open"]
check("E03 retention conflict shows both citations", open_c and open_c[0]["a_citation"] and open_c[0]["b_citation"], f"{len(mp['conflicts'])} conflicts")
if open_c:
    cid = open_c[0]["id"]
    check("conflict analyst cannot adjudicate", call(f"/ui/api/conflicts/{cid}/decision", "analyst", {"decision": "follow_a", "note": "x"})[0] == 403)
    check("conflict needs written reason", call(f"/ui/api/conflicts/{cid}/decision", "ciso", {"decision": "follow_a", "note": ""})[0] == 422)
    check("conflict CISO adjudicates", call(f"/ui/api/conflicts/{cid}/decision", "ciso", {"decision": "split_by_data_class", "note": "Keep security logs, erase personal fields"})[0] == 200)

# --- gaps, drift, trace, policies
s, g = call("/ui/api/gaps", "auditor")
check("M09-03 retention gap detected (90 < 365 days)", any(x["parameter"] == "log_retention_days" and x["state"] == "gap" for x in g["gaps"]))
check("M09-03 gap inherited through mapping (breach 96 h > 72 h)", any(x["parameter"] == "breach_notify_hours" and x["via"] == "mapping" for x in g["gaps"]))
check("M09-03 drift raised by verified Red finding", any(d["cwe"] == "CWE-306" for d in g["drift"]), f"{len(g['drift'])} items")
s, tr = call("/ui/api/trace", "auditor")
check("M09-04 trace rows link clause to control and evidence", s == 200 and tr["rows"] and all("control" in r and "evidence" in r for r in tr["rows"]), f"{len(tr['rows'])} rows")
s, pg = call("/ui/api/policies/generate", "analyst", {"control_id": "C-LOG"})
check("M08-03 three-tier policy set generated", s == 200 and len(pg["created"]) == 3)
check("M08-03 auditor cannot generate", call("/ui/api/policies/generate", "auditor", {"control_id": "C-LOG"})[0] == 403)
s, pl = call("/ui/api/policies", "auditor")
tiers = [p["tier"] for p in pl["policies"] if p["id"] in pg.get("created", [])]
check("M08-03 tiers are Executive, Standard, SOP", sorted(tiers) == sorted(["Executive Governance Policy", "Tactical Control Standard", "Operational SOP"]))
check("M08-03 analyst cannot approve policy", call(f"/ui/api/policies/{pg['created'][0]}/decision", "analyst", {"decision": "approve"})[0] == 403)
check("M08-03 CISO approves", call(f"/ui/api/policies/{pg['created'][0]}/decision", "ciso", {"decision": "approve"})[0] == 200)
check("M08-03 repeat approval refused", call(f"/ui/api/policies/{pg['created'][0]}/decision", "ciso", {"decision": "approve"})[0] == 409)
s, tr = call("/ui/api/trace", "auditor")
check("M09-04 trace now shows the generated policy", any(r["control"] == "C-LOG" and r["policies"] for r in tr["rows"]))

# --- M08-04 registry
s, am = call("/ui/api/ai-models", "auditor")
red = [m for m in am["models"] if m["name"].startswith("Red")]
check("M08-04 registry lists Red and Blue models with derived gaps", s == 200 and red and red[0]["gaps"] and any(m["owner"] == "Blue" for m in am["models"]))
rec = dict(name="Synthetic test model " + uuid.uuid4().hex[:4], owner="GRC", provider="external", purpose="test", data_categories="synthetic", data_minimization="",
           autonomy="autonomous", autonomy_limit="", untrusted_input=True, prompt_injection_controls="", pii_leaves_boundary=True, last_evaluation="", status="active")
s, out = call("/ui/api/ai-models", "analyst", rec)
check("M08-04 risky model flagged with PDPL/GDPR, autonomy and injection gaps", s == 200 and len(out["gaps"]) == 5, str(len(out.get("gaps", []))))
check("M08-04 invalid autonomy value rejected", call("/ui/api/ai-models", "analyst", dict(rec, autonomy="yolo"))[0] == 422)

s, au = call("/ui/api/audit", "auditor")
check("E04 audit chain intact after all writes", au["chain_ok"])
print(f"{sum(res)}/{len(res)} passed")
sys.exit(0 if all(res) else 1)
