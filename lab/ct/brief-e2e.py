"""Runs on blue-soc. Asks for AI briefs of live cases as an analyst does, and checks what is sent, metered and refused (M06-04, E05-01, M01-06).

Usage: brief-e2e.py RULE... Each rule names its newest case. "model" takes the newest case of the nearest-neighbour model that is not from the FortiGate."""
import base64, hmac, json, os, sqlite3, sys, urllib.error, urllib.parse, urllib.request

SECRET, failed = os.environ["BLUE_SECRET"].encode(), 0


def pw(role):
    # pw(): role password — بيشتق كلمة سر للدور المطلوب
    return hmac.digest(SECRET, role.encode(), "sha256").hex()[:24]


def call(path, actor, form=None):
    # call(): console request — بيطلب صفحة أو بيبعت نموذج بحساب المستخدم المحدد
    data = urllib.parse.urlencode(dict(form, csrf=pw("csrf" + actor))).encode() if form is not None else None
    r = urllib.request.Request("http://127.0.0.1:18041" + path, data, {"Authorization": "Basic " + base64.b64encode(f"{actor}:{pw(actor)}".encode()).decode()})
    try:
        with urllib.request.urlopen(r, timeout=90) as a:
            return a.status, a.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, ""


def cases():
    # cases(): recent cases — بيرتّب الحالات حسب وقت فتحها من الأحدث للأقدم
    with sqlite3.connect("file:/opt/trident/state/events.db?mode=ro", uri=True, timeout=20) as c:
        return sorted((json.loads(v) for (v,) in c.execute("select value from records where kind='live_cases'")), key=lambda c: c["opened"], reverse=True)


def check(name, good, detail=""):
    # check(): test result — بيسجّل نتيجة الفحص وبيعرض تفاصيلها
    global failed
    failed += not good
    print("PASS" if good else "FAIL", name, detail, flush=True)


production = lambda c: "FortiGate" in {c["source"]} | {e.get("source") for e in c["evidence"]}
report = lambda: json.loads(call("/admin/report", "admin")[1])["ai"]
before = report()
for rule in sys.argv[1:]:
    case = next((c for c in cases() if not production(c) and (c.get("rule") == rule or rule == "model" and not c.get("rule") and c["metrics"]["failures"])), None)
    if not case:
        check(f"{rule} has a case", False)
        continue
    form = dict(revision=case["revision"], consent="counts-technique-tier")
    code, page = call(f"/incident/{case['id']}/summary", "analyst", form)
    ai = next(c for c in cases() if c["id"] == case["id"]).get("ai", {})
    check(f"{rule} case shows ATT&CK notes and an AI brief", code == 200 and "attack.mitre.org/techniques" in page and bool(ai.get("suggestion")), ai.get("error") or f"{ai['model']}, {ai['tokens']} tokens, {ai['ms']} ms")
    print("      " + (ai.get("suggestion") or "").strip().replace("\n", "\n      "))
after = report()
calls = lambda r: sum(m["calls"] for m in r["modules"])
check("every call is metered", calls(after) - calls(before) <= len(sys.argv) - 1 and after["today"] >= before["today"] and calls(after) > 0, f"{after['today']} of {after['limit']} tokens today")
for m in after["modules"]:
    print("     ", {k: m[k] for k in ("module", "calls", "answered", "tokens", "ms", "cost", "each")})
held = next((c for c in cases() if production(c)), None)
if held:
    check("a case of the production firewall is refused", call(f"/incident/{held['id']}/summary", "analyst", dict(revision=held["revision"], consent="counts-technique-tier"))[0] == 403)
check("only the administrator opens the administration", [call("/admin", r)[0] for r in ("analyst", "approver", "admin")] == [403, 403, 200])
check("the administrator sees no events and signs nothing", call("/telemetry", "admin")[0] == 403 and call("/containment/automatic/pause", "admin", {})[0] == 403)
print("RESULT", "FAIL" if failed else "PASS", failed, "failed")
sys.exit(bool(failed))
