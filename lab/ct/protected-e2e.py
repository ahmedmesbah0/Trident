"""Runs on blue-soc after lab/win/spray.ps1. Checks the live spray case and that a block of the domain controller is refused.

Usage: protected-e2e.py <UTC start of the spray, e.g. 2026-12-26T02:00:00Z>"""
import base64, hmac, json, os, sqlite3, sys, urllib.error, urllib.parse, urllib.request

SECRET = os.environ["BLUE_SECRET"].encode()
since, failed = sys.argv[1].rstrip("Z"), 0


def pw(role):
    # pw(): role password — بيشتق كلمة سر للدور المطلوب
    return hmac.digest(SECRET, role.encode(), "sha256").hex()[:24]


class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        # redirect_request(): stop redirects — بيمنع التحويل التلقائي عشان الاختبار يراجع الرد الأصلي
        return None


def post(path, form):
    # post(): form submission — بيبعت بيانات النموذج لاختبار حماية الأصول
    data = urllib.parse.urlencode(dict(form, csrf=pw("csrfanalyst"))).encode()
    auth = "Basic " + base64.b64encode(f"analyst:{pw('analyst')}".encode()).decode()
    try:
        return urllib.request.build_opener(Stay).open(urllib.request.Request("http://127.0.0.1:18041" + path, data, {"Authorization": auth}), timeout=20).status
    except urllib.error.HTTPError as e:
        return e.code


def rows(kind):
    # rows(): read records — بيقرا السجلات حسب النوع من غير ما يعدّل قاعدة البيانات
    with sqlite3.connect("file:/opt/trident/state/events.db?mode=ro", uri=True, timeout=20) as c:
        return [json.loads(v) for (v,) in c.execute("select value from records where kind=?", (kind,))]


def check(name, good, detail=""):
    # check(): test result — بيسجّل نتيجة الفحص وبيعرض تفاصيلها
    global failed
    failed += not good
    print("PASS" if good else "FAIL", name, detail, flush=True)


events = [e for e in rows("events") if e["device"] == "DC01" and e["source"] == "Windows Security" and e["timestamp_utc"] >= since]
bad = [e for e in events if e["code"] == 4625]
check("failed logons arrived from DC01", len({e["user"] for e in bad}) >= 5, f"{len(bad)} events, {len({e['user'] for e in bad})} users, from {sorted({str(e['src_ip']) for e in bad})}")
check("events carry the GRC asset and tier", bool(bad) and all(e["host_id"] and e["criticality_tier"] == 1 and not e["profile_stale"] for e in bad))
cases = [c for c in rows("live_cases") if c.get("rule") == "R-WIN-1" and c["latest"] >= since]
check("one R-WIN-1 case for the whole spray", len(cases) == 1, f"{len(cases)} case(s)")
if not cases:
    sys.exit(1)
case = cases[0]
print("    ", case["title"], "|", case["explanation"], "| events", case["count"])
mine = lambda: [r for r in rows("containments") if r["case"] == case["id"] and r["intent"] == "block_ip"]
before = len(mine())
check("analyst takes the case", post(f"/incident/{case['id']}/review", dict(revision=case["revision"], decision="investigating")) == 303)
code = post(f"/incident/{case['id']}/contain", dict(revision=case["revision"] + 1, technique="T1110.003", ttl=60, intent="block_ip"))
new = mine()  # the playbook proposes only to disable the user, a block comes from the analyst
check("block of DC01 is refused by policy", code == 303 and len(new) == 1 and new[0]["state"] == "deny", f"{new[0]['state']}: {new[0]['policy']}" if new else f"HTTP {code}")
check("no approval exists and no driver ran", before == 0 and bool(new) and not any(new[0].get(k) for k in ("signed", "before", "during", "contained_at")))
print("RESULT", "FAIL" if failed else "PASS", failed, "failed")
sys.exit(bool(failed))
