# الاحتواء: بعد موافقة شخصين، بينفّذ إجراء واحد قابل للتراجع، يتأكد منه ببروبين، ولو فشل بيرجّع كل حاجة زي ما كانت.
"""Time-limited containment for live cases (M07-01..04).

The console only records requests and signed approvals. A separate worker holds the credentials, repeats every policy
check, applies one reversible action, verifies it with two independent probes and always rolls back.

Two ways lead to an action. An analyst asks and a different person signs. Or a correlation rule opened the case and its
playbook proposes the action: a block of a tier 3 or 4 lab host runs at once when the measured precision of that rule
is high enough, everything else waits for a person.
"""

import json
import os
import time
from datetime import timedelta
from pathlib import Path
from uuid import NAMESPACE_URL, uuid5

from .correlation import matches
from .directory import ACCOUNT
from .events import instant
from .incidents import accept, timing
from .policy import automatic, confirmed, consume, sign
from .store import now, uid

KIND = "containments"
OPEN = ("approval", "approved", "applying", "active")
TTL = (30, 300)
# Addresses that must never be blocked, whatever the inventory says.
PROTECTED = {"10.41.20.1", "10.41.20.10", "10.41.20.20", "10.41.20.30", "172.16.1.1", "172.16.1.4", "172.16.1.10"}
TECHNIQUES = {
    "T1110.001": "Password guessing",
    "T1110.003": "Password spraying",
    "T1548.003": "Sudo and su abuse",
    "T1053.003": "Cron persistence",
    "T1071.004": "DNS tunneling",
    "T1558.003": "Kerberoasting",
    "T1190": "Exploit of a public-facing application",
}
# Intent: policy action, driver, wording. Detection code never names a vendor.
INTENTS = {
    "block_ip": ("restrict", "opnsense", "Block the address on OPNsense"),
    "isolate_host": ("isolate", "linux", "Isolate the host with nftables"),
    "disable_user": ("disable", "ad", "Disable the account in Active Directory"),
}
PLAYBOOK = {
    "R-NET-1": ("block_ip",),
    "R-LIN-1": ("block_ip", "isolate_host"),
    "R-LIN-2": ("block_ip", "isolate_host"),
    "R-WIN-1": ("disable_user",),
    "R-WIN-2": ("disable_user",),
    "R-WEB-1": ("block_ip",),
}
FRESH = 600  # seconds after which a playbook no longer starts by itself


def inventory():
    """RESPONSE_TARGETS = {"LIN01": {"asset": id, "ip": address, "role": "linux", "criticality_tier": 3, "can": ["block_ip"]}}"""
    # inventory(): parse response targets from the env var — بيقرأ الأجهزة المستهدفة من المتغيّر البيئي
    hosts = json.loads(os.getenv("RESPONSE_TARGETS") or "{}")
    return {
        t["asset"]: dict(t, device=name, can=t.get("can", ["block_ip"]), protected=t["ip"] in PROTECTED)
        for name, t in hosts.items()
    }


def precision():
    """Measured precision of each rule on the labelled lab runs, and the level an automatic action needs."""
    # precision(): load measured rule precision and threshold — بيحمّل دقة القواعد والحد المطلوب للأوتوماتيك
    try:
        return json.loads((Path(__file__).parent.parent / "evaluation-rules.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return dict(threshold=None, rules={})


def target_of(case, targets):
    """The one inventory host all the evidence came from, or None."""
    # target_of(): the single host all evidence came from — بيحدّد الجهاز الوحيد اللي كل الأدلة جت منه
    devices = {e.get("device") for e in case["evidence"]}
    addresses = {e.get("src_ip") for e in case["evidence"]}
    found = [k for k, t in targets.items() if devices == {t["device"]} or addresses == {t["ip"]}]
    return found[0] if len(found) == 1 else None


def account_of(case):
    """The synthetic account the evidence ends with, or None. For a spray that is the one whose password was found."""
    # account_of(): the synthetic lab account in the evidence — بيطلّع حساب اللاب اللي في الأدلة
    user = str(case["evidence"][-1].get("user") or "").casefold()
    return user if ACCOUNT.fullmatch(user) else None


def alert(row, context):
    # alert(): wrap a row with its id and context — بيلفّ الصف مع الـ id والسياق
    return dict(row, id_alert=row["id"], context=context)


def subject(row, targets):
    """What the policy judges. Disabling an account is judged by the account, not by the server that holds it."""
    # subject(): what the policy judges for this action — بيبني الحاجة اللي السياسة بتحكم عليها
    known = targets.get(row["target"])
    if known and row["action"] == "disable":
        known = dict(known, role="test_user", protected=not ACCOUNT.fullmatch(row["account"] or ""))
    return {row["target"]: known} if known else {}


def draft(case, intent, technique, ttl, actor, targets):
    # draft(): validate inputs and build a containment request — بيتأكد من المدخلات ويبني طلب الاحتواء
    if technique not in TECHNIQUES or intent not in INTENTS or not TTL[0] <= ttl <= TTL[1]:
        raise ValueError("technique, action or duration")
    target = target_of(case, targets)
    if not target:
        raise RuntimeError("no single containable host")
    host, (action, driver, _) = targets[target], INTENTS[intent]
    if intent not in host["can"] and not host["protected"]:
        raise RuntimeError("no driver for this action on this host")
    account = account_of(case) if intent == "disable_user" else None
    if intent == "disable_user" and not account:
        raise RuntimeError("no lab test account in the evidence")
    return dict(
        id=uid(),
        case=case["id"],
        target=target,
        device=host["device"],
        ip=host["ip"],
        account=account,
        tier=host["criticality_tier"],
        intent=intent,
        action=action,
        driver=driver,
        version="policy-1",
        technique=technique,
        rule=case.get("rule"),
        ttl=ttl,
        title=case["title"],
        reason=case["explanation"],
        evidence=[e["event_id"] for e in case["evidence"]],
        started_at=min(case["evidence"], key=lambda e: instant(e["timestamp_utc"]))["timestamp_utc"],
        detected_at=case["opened"],
        requested_by=actor,
        requested_at=now(),
    )


def pending(db, row):
    # pending(): is an equivalent request already open — بيشوف لو فيه طلب زيّه مفتوح بالفعل
    return any(
        all(r.get(k) == row.get(k) for k in ("target", "action", "account")) and r["state"] in OPEN
        for r in db.all(KIND)
    )


def record(db, row, state, why):
    # record(): persist a request with its verdict and audit it — بيخزّن الطلب مع الحكم ويسجّله
    row.update(state=state, policy=why)
    db.put(KIND, row["id"], row)
    db.log(actor=row["requested_by"], containment=row["id"], live_case=row["case"], intent=row["intent"], verdict=state, policy=why)
    return row


def request(db, case, technique, ttl, actor, context, targets, intent="block_ip"):
    """Analyst step. Stores the policy verdict with the evidence the approver will see."""
    # request(): analyst step storing the policy verdict — خطوة المحلّل بتخزّن حكم السياسة مع الأدلة
    row = draft(case, intent, technique, ttl, actor, targets)
    if case["state"] != "investigating":
        raise RuntimeError("take the case into investigation first")
    if pending(db, row):
        raise RuntimeError("already requested")
    verdict, why = confirmed(alert(row, context), subject(row, targets))
    return record(db, row, verdict, why)


# ---- playbooks -------------------------------------------------------------------------------------------------------

def settings():
    """AUTO_RESPONSE = {"hosts": ["LIN01"], "ttl": 60, "per_hour": 6}. Without it every proposal waits for a person."""
    # settings(): read the automatic-response config — بيقرأ إعدادات الرد الأوتوماتيك
    return json.loads(os.getenv("AUTO_RESPONSE") or "{}")


def paused(db):
    # paused(): is the automatic tier paused — بيشوف لو الرد الأوتوماتيك متوقّف
    return bool((db.get("switch", "automatic") or {}).get("paused"))


def judge(db, row, context, targets):
    """Verdict for a playbook action. The limits here come before the score, so a burst of alerts cannot cut the lab off."""
    # judge(): verdict for a playbook action within rate limits — بيحكم على إجراء الـ playbook في حدود المعدّل
    known, auto = precision(), settings()
    verdict, why = automatic(
        alert(row, context), subject(row, targets), known["rules"].get(row["rule"], {}).get("confidence"), known["threshold"]
    )
    if verdict != "auto":
        return verdict, why
    if row["device"] not in auto.get("hosts", []):
        return "approval", "Automatic response is not enabled for this host. A person must approve."
    if paused(db):
        return "approval", "Automatic response is paused. A person must approve."
    since = instant(now()) - timedelta(hours=1)
    recent = [r for r in db.all(KIND) if r.get("mode") == "automatic" and r["id"] != row["id"] and instant(r["requested_at"]) > since]
    if len(recent) >= auto.get("per_hour", 6):
        return "approval", f"{len(recent)} automatic blocks in the last hour. A person must approve."
    return verdict, why


def holds(case, limits, admins):
    """The rule still completes on the stored evidence, so an edited case cannot start an action."""
    # holds(): does the rule still fire on the stored evidence — بيتأكد إن القاعدة لسه بتتحقّق على الأدلة المخزّنة
    return any(rule == case["rule"] for rule, _, _ in matches(case["evidence"], limits, admins))


def plan(db, lookup, targets, limits, admins):
    """Turns new rule cases into playbook actions. Runs in the worker, never in the console or the detector."""
    # plan(): turn fresh rule cases into playbook actions in the worker — بيحوّل الحالات الجديدة لإجراءات ينفّذها العامل
    with db.transaction():
        done = {r["id"] for r in db.all("playbooks")}
        cases = [
            c
            for c in db.all("live_cases")
            if c.get("rule") in PLAYBOOK
            and c["id"] not in done
            and c["state"] in ("open", "investigating")
            and (instant(now()) - instant(c["opened"])).total_seconds() < FRESH
        ]
    rows = []
    for case in cases:
        asset = target_of(case, targets)
        context = lookup(asset) if asset else None
        with db.transaction():
            notes = []
            for intent in PLAYBOOK[case["rule"]]:
                try:
                    if not holds(case, limits, admins):
                        raise RuntimeError("the rule does not hold on the stored evidence")
                    row = draft(case, intent, case["technique"], settings().get("ttl", 60), "playbook " + case["rule"], targets)
                    if pending(db, row):
                        raise RuntimeError("already requested")
                except (RuntimeError, ValueError) as exc:
                    notes.append(f"{intent}: {exc}")
                    continue
                verdict, why = judge(db, row, context, targets)
                if verdict == "auto":
                    row.update(mode="automatic", decided_by="policy", decided_at=now())
                record(db, row, "approved" if verdict == "auto" else verdict, why)
                rows.append(row)
                notes.append(f"{intent}: {row['state']}")
            db.put("playbooks", case["id"], dict(id=case["id"], at=now(), steps=notes))
            db.log(actor="playbook", live_case=case["id"], steps=notes)
    return rows


def decide(db, key, vote, actor, secret):
    """Approver step. The signature is bound to this target, action and policy version for two minutes."""
    # decide(): approver signs or denies the request — خطوة المعتمِد بتوقّع أو ترفض الطلب
    row = db.get(KIND, key)
    if not row or row["state"] != "approval":
        raise RuntimeError("not awaiting approval")
    if actor == row["requested_by"]:
        raise PermissionError
    if vote == "approve":
        row.update(state="approved", mode="approved", signed=sign(alert(row, None), actor, secret))
    else:
        row["state"] = "denied"
    row.update(decided_by=actor, decided_at=now())
    db.put(KIND, key, row, True)
    db.log(actor=actor, containment=key, vote=vote, state=row["state"])
    return row


def release(db, key, actor):
    # release(): mark an active containment for release — بيعلّم الاحتواء النشط إنه يترفع
    row = db.get(KIND, key)
    if not row or row["state"] != "active":
        raise RuntimeError("not active")
    row["release_by"] = actor
    db.put(KIND, key, row, True)
    db.log(actor=actor, containment=key, release=True)


def publish(db, row, status):
    """Queue an incident revision for GRC. Missing times stay null."""
    # publish(): queue an incident revision for GRC — بيضيف نسخة الحادثة لطابور الحوكمة
    old = row.get("incident") or {}
    what = row["account"] if row["action"] == "disable" else row["device"]
    by = "automatic policy, " + row["policy"] if row.get("mode") == "automatic" else "approved by " + row["decided_by"]
    run = (db.get("tags", row["evidence"][0]) or {}).get("X-Exercise-Run-ID")
    item = dict(
        schema_version="1.0",
        incident_id=str(uuid5(NAMESPACE_URL, "trident/containment/" + row["id"])),
        revision=old.get("revision", 0) + 1,
        target_asset=row["target"],
        exercise_run_id=run or "untagged-" + row["case"],  # never looks like a real exercise
        mitre_technique_id=row["technique"],
        finding_id=None,
        started_at=row["started_at"],
        detected_at=row["detected_at"],
        contained_at=row.get("contained_at"),
        recovered_at=row.get("recovered_at"),
        containment_action=f"{row['intent']} {what} on {row['driver']}, {by}",
        approval_id=row["signed"]["token"]["id"] if row.get("signed") else None,
        residual_status=status,
        xai=dict(evidence=row["evidence"], reason=row["reason"], alert_id=row["case"]),
    )
    item.update(timing(item))
    if accept(db, item) != 201:
        raise ValueError("incident not queued")
    row["incident"] = item
    db.put(KIND, row["id"], row, True)


# The attacked asset of a detection that has no containable host of its own: the lab web application in GRC.
VICTIMS = {"R-WEB-1": "a9cacfe9-b46b-58d7-8c56-1ff199cb80f8"}


def report(db, case):
    """Queue what an analyst decided about a web attack for GRC. It claims a detection only, never a containment."""
    # report(): queue a detection-only incident after the analyst decision — بيبعت قرار المحلّل للحوكمة من غير ادعاء احتواء
    target = VICTIMS.get(case.get("rule"))
    if not target:
        return
    key = str(uuid5(NAMESPACE_URL, "trident/case/" + case["id"]))
    sent = sum(i["incident_id"] == key for i in db.all("incidents"))
    if case["state"] == "benign" and not sent:
        return  # a false alarm that GRC never heard of is not an incident
    run = (db.get("tags", case["evidence"][0]["event_id"]) or {}).get("X-Exercise-Run-ID")
    item = dict(
        schema_version="1.0",
        incident_id=key,
        revision=1 + sent,
        target_asset=target,
        exercise_run_id=run or "untagged-" + case["id"],
        mitre_technique_id=case["technique"],
        finding_id=None,
        started_at=min((e["timestamp_utc"] for e in case["evidence"]), key=instant),
        detected_at=case["opened"],
        contained_at=None,
        recovered_at=None,
        containment_action="none",
        approval_id=None,
        residual_status=case["state"],
        xai=dict(evidence=[e["event_id"] for e in case["evidence"]], reason=case["explanation"], alert_id=case["id"]),
    )
    item.update(timing(item))
    if accept(db, item) != 201:
        raise ValueError("incident not queued")


def save(db, row, **changes):
    # save(): persist worker changes, keep any pending release — بيخزّن تغييرات الـ worker ويحافظ على طلب الرفع
    row.update(changes)
    with db.transaction():
        # Keep a release request that arrived while the worker was busy.
        stored = db.get(KIND, row["id"]) or {}
        if stored.get("release_by"):
            row["release_by"] = stored["release_by"]
        db.put(KIND, row["id"], row, True)
        db.log(actor="response-worker", containment=row["id"], state=row["state"], error=row.get("error"))


def undo(db, row, driver, probe):
    """Rollback is not optional. A block we cannot prove removed stays visible as reconcile."""
    # undo(): roll back and verify, else stay reconcile — بيراجع التراجع عن التغييرات وبيسيب الحالة قيد التسوية لو التأكيد فشل
    state = "reconcile"
    try:
        if driver.rollback():
            row["after"] = list(probe())
            if row["after"] == [True, True]:
                state = "restored" if row.get("contained_at") else "unverified-restored"
                row["recovered_at"] = now()
    except Exception as exc:
        row["rollback_error"] = type(exc).__name__
    save(db, row, state=state)
    if state == "restored" and row.get("incident"):
        with db.transaction():
            publish(db, row, "restored")


def run(db, row, driver, probe, lookup, targets, secret, sleep=time.sleep, clock=time.time):
    """Worker step for one approved request. The probes answer (target, control): host path or log-on, both true when healthy."""
    # run(): apply one approved action with probes and a TTL — بينفّذ إجراء معتمَد واحد مع فحص ومدة صلاحية
    context = lookup(row["target"])
    auto = row.get("mode") == "automatic"
    with db.transaction():
        verdict, why = judge(db, row, context, targets) if auto else confirmed(alert(row, context), subject(row, targets))
        if auto:  # single use, like a signature
            ok = verdict == "auto" and db.put("used", row["id"], dict(policy=why)) == 201
        else:
            ok = verdict == "approval" and consume(db, alert(row, context), row.get("signed"), secret)
    if not ok:
        return save(db, row, state="refused", policy=why if verdict != "approval" or auto else "Approval expired or already used")
    acts_on = dict(restrict=row["ip"], isolate=row["device"], disable=row["account"])[row["action"]]
    if driver.target != acts_on or targets[row["target"]]["ip"] != row["ip"] or context["profile"]["ip_or_url"] != row["ip"]:
        return save(db, row, state="refused", policy="Address does not match the asset profile")
    try:
        driver.precheck()
        row["before"] = list(probe())
        if row["before"] != [True, True]:
            raise RuntimeError("baseline")
    except Exception as exc:
        return save(db, row, state="failed", error=type(exc).__name__ + ": " + str(exc)[:80])
    save(db, row, state="applying")
    try:
        driver.apply()
        row["readback"] = driver.readback() is True
        row["during"] = list(probe())
        if row["readback"] and row["during"] == [False, True]:  # the target lost it, the control kept it
            row.update(contained_at=now(), expires=clock() + row["ttl"])
            save(db, row, state="active")
            with db.transaction():
                publish(db, row, "contained")
            while clock() < row["expires"]:
                with db.transaction():
                    if (db.get(KIND, row["id"]) or {}).get("release_by"):
                        break
                sleep(2)
        else:
            row["error"] = "not proven by the probes"
    except Exception as exc:
        row["error"] = type(exc).__name__
    finally:
        undo(db, row, driver, probe)


def recover(db, row, driver, probe):
    """After a worker restart, remove whatever an interrupted run left behind."""
    # recover(): clean up whatever an interrupted run left — بينضّف أثر تشغيل اتقطع بعد إعادة التشغيل
    row["interrupted"] = True
    undo(db, row, driver, probe)
