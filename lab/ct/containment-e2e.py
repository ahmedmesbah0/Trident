"""Runs on blue-soc after an attack from lin01. Drives the console exactly as two people would and prints evidence.

Usage: containment-e2e.py ATTACK CONTROL [password|tunnel]. Both are UTC minutes, the start of the attack and of the harmless control."""
import base64, hmac, json, os, re, sqlite3, sys, time, urllib.error, urllib.parse, urllib.request

SECRET = os.environ["BLUE_SECRET"].encode()
BASE = "http://127.0.0.1:18041"
failed = 0


def pw(role):
    # pw(): role password — بيشتق كلمة سر للدور المطلوب
    return hmac.digest(SECRET, role.encode(), "sha256").hex()[:24]


class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        # redirect_request(): stop redirects — بيمنع التحويل التلقائي عشان الاختبار يراجع الرد الأصلي
        return None


http = urllib.request.build_opener(Stay)


def call(path, actor, form=None):
    # call(): console request — بيطلب صفحة أو بيبعت نموذج بحساب المستخدم المحدد
    data = urllib.parse.urlencode(dict(form, csrf=pw("csrf" + actor))).encode() if form is not None else None
    r = urllib.request.Request(BASE + path, data, {"Authorization": "Basic " + base64.b64encode(f"{actor}:{pw(actor)}".encode()).decode()})
    try:
        with http.open(r, timeout=20) as a:
            return a.status, a.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, ""


def rows(kind):
    # rows(): read records — بيقرا السجلات حسب النوع من غير ما يعدّل قاعدة البيانات
    with sqlite3.connect("file:/opt/trident/state/events.db?mode=ro", uri=True, timeout=20) as c:
        return [json.loads(v) for (v,) in c.execute("select value from records where kind=?", (kind,))]


def check(name, good, detail=""):
    # check(): test result — بيسجّل نتيجة الفحص وبيعرض تفاصيلها
    global failed
    failed += not good
    print(("PASS " if good else "FAIL ") + name, detail, flush=True)


attack, benign = sys.argv[1:3]
kind = sys.argv[3] if len(sys.argv) > 3 else "password"
feed, counted, technique, what = dict(
    password=("Linux auth", "failure", "T1110.001", "repeated failures"), tunnel=("OPNsense", "dns", "T1071.004", "the DNS tunnel"))[kind]
cases = [c for c in rows("live_cases") if c["source"] == feed]
stored = [e for e in rows("events") if e["source"] == feed and e["kind"] == counted and e["src_ip"] in (None, "10.41.20.41") and benign <= e["timestamp_utc"][:16] < attack]
check("harmless control raised no alert", bool(stored) and not any(c["latest"][:16] >= benign and c["start"][:16] < attack for c in cases),
      f"{len(stored)} {counted} records stored from {benign}")
if kind == "tunnel":
    cases = [c for c in cases if c.get("rule") == "R-NET-1"]
case = next((c for c in cases if c["start"][:16] >= attack), None)
check(what + " raised an alert", bool(case))
if not case:
    sys.exit(1)
print("     ", case["title"], "| score", case["score"], "| records", case["count"], "| tier", case["evidence"][0]["criticality_tier"])
print("     ", case["explanation"])
check("alert carries evidence and explanation", bool(case["explanation"] and case["evidence"]))
path = "/incident/" + case["id"]
ask = dict(revision=case["revision"], technique=technique, ttl=30)
check("containment refused before investigation", call(path + "/contain", "analyst", ask)[0] == 409)
check("analyst takes the case", call(path + "/review", "analyst", dict(revision=case["revision"], decision="investigating"))[0] == 303)
ask["revision"] += 1
check("approver cannot request", call(path + "/contain", "approver", ask)[0] == 403)
check("analyst requests containment", call(path + "/contain", "analyst", ask)[0] == 303)
row = next(r for r in rows("containments") if r["case"] == case["id"])
key = "/containment/" + row["id"]
check("nothing is blocked while waiting", row["state"] == "approval", row["policy"])
check("analyst cannot approve", call(key + "/approve", "analyst", {})[0] == 403)
check("approver sees the explanation", case["explanation"].split(".")[0] in call("/telemetry?view=response", "approver")[1])
check("approver signs", call(key + "/approve", "approver", {})[0] == 303)
end = time.time() + 75
while time.time() < end:
    row = next(r for r in rows("containments") if r["id"] == row["id"])
    if row["state"] not in ("approved", "applying", "active"):
        break
    time.sleep(2)
check("block verified, then rolled back", row["state"] == "restored", row.get("error") or "")
for phase in ("before", "during", "after"):
    print(f"      {phase:7} LIN01 to firewall {row.get(phase, ['?'])[0]} | control host {row.get(phase, ['?', '?'])[1]}")
check("replayed approval refused", call(key + "/approve", "approver", {})[0] == 409)
denied = [e for e in rows("events") if e["source"] == "OPNsense" and e["kind"] == "denied" and e["src_ip"] == row["ip"]
          and row.get("contained_at", "~")[:16] <= e["timestamp_utc"][:16]]
check("OPNsense logged the blocked traffic", bool(denied), f"{len(denied)} records")
sent = sorted((r for r in rows("incidents") if r["approval_id"] == row["signed"]["token"]["id"]), key=lambda r: r["revision"])
check("two incident revisions queued", [r["residual_status"] for r in sent] == ["contained", "restored"])
for r in sent:
    print("     ", {k: r[k] for k in ("incident_id", "revision", "mitre_technique_id", "mttd_sec", "mttc_sec", "mttr_sec", "residual_status")})
print("RESULT", "FAIL" if failed else "PASS", failed, "failed")
sys.exit(bool(failed))
