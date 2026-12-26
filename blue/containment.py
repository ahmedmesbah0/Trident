"""Human-approved, time-limited containment for confirmed live cases (M07-01..04).

The console only records requests and signed approvals. A separate worker holds the firewall credential, repeats
every policy check, applies one reversible block, verifies it with two independent probes and always rolls back.
Nothing here runs without an analyst request and a signature from a different account.
"""

import json
import os
import time
from uuid import NAMESPACE_URL, uuid5

from .events import instant
from .incidents import accept, timing
from .policy import confirmed, consume, sign
from .response_lab import verified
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
}


def inventory():
    """RESPONSE_TARGETS = {"LIN01": {"asset": id, "ip": address, "role": "linux", "criticality_tier": 3}}"""
    hosts = json.loads(os.getenv("RESPONSE_TARGETS") or "{}")
    return {
        t["asset"]: dict(t, device=name, protected=t["ip"] in PROTECTED)
        for name, t in hosts.items()
    }


def target_of(case, targets):
    """The one inventory host all the evidence came from, or None."""
    devices = {e.get("device") for e in case["evidence"]}
    addresses = {e.get("src_ip") for e in case["evidence"]}
    found = [k for k, t in targets.items() if devices == {t["device"]} or addresses == {t["ip"]}]
    return found[0] if len(found) == 1 else None


def alert(request, context):
    return dict(request, id_alert=request["id"], context=context)


def request(db, case, technique, ttl, actor, context, targets):
    """Analyst step. Stores the policy verdict with the evidence the approver will see."""
    if technique not in TECHNIQUES or not TTL[0] <= ttl <= TTL[1]:
        raise ValueError("technique or duration")
    if case["state"] != "investigating":
        raise RuntimeError("take the case into investigation first")
    target = target_of(case, targets)
    if not target:
        raise RuntimeError("no single containable host")
    if any(r["target"] == target and r["state"] in OPEN for r in db.all(KIND)):
        raise RuntimeError("already requested")
    row = dict(
        id=uid(),
        case=case["id"],
        target=target,
        device=targets[target]["device"],
        ip=targets[target]["ip"],
        tier=targets[target]["criticality_tier"],
        action="restrict",
        driver="opnsense",
        version="policy-1",
        technique=technique,
        ttl=ttl,
        title=case["title"],
        reason=case["explanation"],
        evidence=[e["event_id"] for e in case["evidence"]],
        started_at=min(case["evidence"], key=lambda e: instant(e["timestamp_utc"]))["timestamp_utc"],
        detected_at=case["opened"],
        requested_by=actor,
        requested_at=now(),
    )
    verdict, why = confirmed(alert(row, context), targets)
    row.update(state="approval" if verdict == "approval" else verdict, policy=why)
    db.put(KIND, row["id"], row)
    db.log(actor=actor, containment=row["id"], live_case=case["id"], verdict=verdict, policy=why)
    return row


def decide(db, key, vote, actor, secret):
    """Approver step. The signature is bound to this target, action and policy version for two minutes."""
    row = db.get(KIND, key)
    if not row or row["state"] != "approval":
        raise RuntimeError("not awaiting approval")
    if actor == row["requested_by"]:
        raise PermissionError
    if vote == "approve":
        row.update(state="approved", signed=sign(alert(row, None), actor, secret))
    else:
        row["state"] = "denied"
    row.update(decided_by=actor, decided_at=now())
    db.put(KIND, key, row, True)
    db.log(actor=actor, containment=key, vote=vote, state=row["state"])
    return row


def release(db, key, actor):
    row = db.get(KIND, key)
    if not row or row["state"] != "active":
        raise RuntimeError("not active")
    row["release_by"] = actor
    db.put(KIND, key, row, True)
    db.log(actor=actor, containment=key, release=True)


def publish(db, row, status):
    """Queue an incident revision for GRC. Missing times stay null."""
    old = row.get("incident") or {}
    item = dict(
        schema_version="1.0",
        incident_id=str(uuid5(NAMESPACE_URL, "trident/containment/" + row["id"])),
        revision=old.get("revision", 0) + 1,
        target_asset=row["target"],
        exercise_run_id=(db.get("tags", row["evidence"][0]) or {}).get("X-Exercise-Run-ID") or row["case"],
        mitre_technique_id=row["technique"],
        finding_id=None,
        started_at=row["started_at"],
        detected_at=row["detected_at"],
        contained_at=row.get("contained_at"),
        recovered_at=row.get("recovered_at"),
        containment_action=f"block_ip {row['device']} on {row['driver']}, approved by {row['decided_by']}",
        approval_id=row["signed"]["token"]["id"],
        residual_status=status,
        xai=dict(evidence=row["evidence"], reason=row["reason"], alert_id=row["case"]),
    )
    item.update(timing(item))
    if accept(db, item) != 201:
        raise ValueError("incident not queued")
    row["incident"] = item
    db.put(KIND, row["id"], row, True)


def save(db, row, **changes):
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
    """Worker step for one approved request."""
    context = lookup(row["target"])
    verdict, why = confirmed(alert(row, context), targets)
    with db.transaction():
        ok = verdict == "approval" and consume(db, alert(row, context), row.get("signed"), secret)
    if not ok:
        return save(db, row, state="refused", policy=why if verdict != "approval" else "Approval expired or already used")
    if driver.target != row["ip"] or targets[row["target"]]["ip"] != row["ip"] or context["profile"]["ip_or_url"] != row["ip"]:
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
        if row["readback"] and verified("block_ip", *row["during"]):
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
            row["error"] = "block not proven by the probes"
    except Exception as exc:
        row["error"] = type(exc).__name__
    finally:
        undo(db, row, driver, probe)


def recover(db, row, driver, probe):
    """After a worker restart, remove whatever an interrupted run left behind."""
    row["interrupted"] = True
    undo(db, row, driver, probe)
