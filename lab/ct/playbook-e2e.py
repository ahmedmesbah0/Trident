"""Runs on blue-soc after a self-test attack. Watches the playbook, signs what waits for a person, and prints evidence.

Usage: playbook-e2e.py KIND CONTROL ATTACK [release]. CONTROL and ATTACK are UTC times: start of the harmless activity and of the attack.
"ready" stops when the last failed log-on is younger than the eleven minutes that the password rule looks back. An earlier run would count as part of a new one.
With "release" the approver ends each signed action after a few seconds. Without it every action runs until its time limit."""
import base64, hmac, json, os, sqlite3, sys, time, urllib.error, urllib.parse, urllib.request

SECRET = os.environ["BLUE_SECRET"].encode()
KINDS = {  # rule, actions without a person, actions that wait for a signature
    "tunnel": ("R-NET-1", ["block_ip"], []),
    "sudoers": ("R-LIN-2", ["block_ip"], ["isolate_host"]),
    "cron": ("R-LIN-1", [], ["block_ip", "isolate_host"]),
    "spray": ("R-WIN-1", [], ["disable_user"]),
    "kerberoast": ("R-WIN-2", [], ["disable_user"]),
    "lateral": ("G-LAT-1", [], []),  # a model, not a rule, so it only informs a person
    "arp": ("R-NET-2", [], []),  # the address belongs to the victim, so there is nothing safe to block
}
failed = 0


def pw(role):
    # pw(): role password — بيشتق كلمة سر للدور المطلوب
    return hmac.digest(SECRET, role.encode(), "sha256").hex()[:24]


class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        # redirect_request(): stop redirects — بيمنع التحويل التلقائي عشان الاختبار يراجع الرد الأصلي
        return None


def call(path, actor, form=None):
    # call(): console request — بيطلب صفحة أو بيبعت نموذج بحساب المستخدم المحدد
    data = urllib.parse.urlencode(dict(form, csrf=pw("csrf" + actor))).encode() if form is not None else None
    r = urllib.request.Request("http://127.0.0.1:18041" + path, data, {"Authorization": "Basic " + base64.b64encode(f"{actor}:{pw(actor)}".encode()).decode()})
    try:
        with urllib.request.build_opener(Stay).open(r, timeout=20) as a:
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


def until(question, seconds):
    # until(): bounded wait — بيكرّر الفحص لحد ما الشرط يتحقق أو المهلة تخلص
    end = time.time() + seconds
    while True:
        found = question()
        if found or time.time() > end:
            return found
        time.sleep(1)


def one(key):
    # one(): containment lookup — بيجيب سجل الاحتواء بالمعرّف المطلوب
    return next(r for r in rows("containments") if r["id"] == key)


def follow(row, early=False):
    """Waits for the end of one action and prints what the probes saw."""
    # follow(): action tracking — بيتابع إجراء الاحتواء لحد نهايته وبيعرض نتائج الفحص
    live = until(lambda: one(row["id"])["state"] not in ("approval", "approved", "applying") and one(row["id"]), 100) or one(row["id"])
    if early and live["state"] == "active":
        time.sleep(8)
        check("approver ends it early", call(f"/containment/{row['id']}/release", "approver", {})[0] == 303)
    done = until(lambda: one(row["id"])["state"] not in ("approved", "applying", "active") and one(row["id"]), 90) or one(row["id"])
    what = f"{done['intent']} {done['account'] or done['device']} on {done['driver']}"
    check(what + " proven, then rolled back", done["state"] == "restored", done.get("error") or "")
    for i, name in enumerate((done["account"] or done["device"], "control")):
        print(f"      {name:10}", " | ".join(f"{p} {(done.get(p) or ['?', '?'])[i]}" for p in ("before", "during", "after")))
    sent = sorted((r for r in rows("incidents") if r["xai"].get("alert_id") == done["case"] and r["containment_action"].startswith(what)), key=lambda r: r["revision"])
    check("GRC gets both revisions", [r["residual_status"] for r in sent] == ["contained", "restored"])
    for r in sent[-1:]:
        print("     ", r["containment_action"])
        print("     ", {k: r[k] for k in ("incident_id", "mitre_technique_id", "mttd_sec", "mttc_sec", "mttr_sec", "approval_id")})
    return done


if sys.argv[1] == "ready":
    last = max((e["timestamp_utc"] for e in rows("events") if e.get("code") == 4625), default="")
    if last >= time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() - 660)):
        sys.exit(f"Failed log-ons at {last} still count. Wait until the time is 11 minutes later.")
    sys.exit()
kind, benign, attack = sys.argv[1:4]
early = "release" in sys.argv[4:]
rule, alone, signed = KINDS[kind]
mine = lambda: [c for c in rows("live_cases") if c.get("rule") == rule]
case = until(lambda: next((c for c in mine() if c["opened"] >= attack), None), 40)
check("harmless activity opened no case and no action", not any(benign <= c["opened"] < attack for c in mine()), f"from {benign}")
check(f"{kind} opened a {rule} case", bool(case))
if not case:
    sys.exit(1)
print("     ", case["title"], "| records", case["count"], "| tier", case["evidence"][-1]["criticality_tier"], "|", case["explanation"])
if not alone + signed:
    time.sleep(6)
plan = until(lambda: len(p := {r["intent"]: r for r in rows("containments") if r["case"] == case["id"]}) == len(alone + signed) and p, 20 if alone + signed else 0) or {}
check("the playbook proposed its actions", set(plan) == set(alone + signed), ", ".join(plan))
for intent in alone:
    row = plan[intent]
    check(f"{intent} started without a person", row.get("mode") == "automatic" and row["decided_by"] == "policy" and not row.get("signed"), row["policy"])
for intent in signed:
    row = one(plan[intent]["id"])
    check(f"{intent} waits for a person", row["state"] == "approval" and not row.get("before"), row["policy"])
for intent in alone:
    follow(plan[intent])
for intent in signed:
    key = "/containment/" + plan[intent]["id"]
    check("analyst cannot approve", call(key + "/approve", "analyst", {})[0] == 403)
    check("approver sees the reason", case["explanation"].split(".")[0] in call("/telemetry?view=response", "approver")[1])
    check("approver signs", call(key + "/approve", "approver", {})[0] == 303)
    follow(plan[intent], early)
    check("replayed approval refused", call(key + "/approve", "approver", {})[0] == 409)
check("one case and no extra action", len([c for c in mine() if c["opened"] >= attack]) == 1 and len([r for r in rows("containments") if r["case"] == case["id"]]) == len(plan))
print("RESULT", "FAIL" if failed else "PASS", failed, "failed")
sys.exit(bool(failed))
