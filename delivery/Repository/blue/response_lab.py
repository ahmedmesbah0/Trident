"""Short supervised verification window only. No background live executor."""

import time

from .policy import consume, decide
from .store import now


def verified(intent, red, control):
    # verified(): probe result matches the intent — بيتأكد إن نتيجة البروب بتطابق هدف الأكشن المطلوب
    if intent == "block_ip":
        return red is False and control is True
    if intent == "isolate_host":
        return red is False and control is False
    return False


def exercise(db, alert, inventory, threshold, factory, probe, secret, signed=None):
    # exercise(): supervised apply-then-rollback run — بيطبّق الإجراء تحت إشراف وبيعمله رول باك وبيسجّل الإيصال
    verdict, reason = decide(alert, threshold, inventory=inventory)
    if verdict not in ("auto", "approval"):
        return verdict
    target = inventory[alert["target"]]
    if alert["action"] == "restrict" and target.get("binding") != alert["context"][
        "profile"
    ].get("ip_or_url"):
        return "deny"
    if target.get("driver") != alert["driver"] or not target.get("binding"):
        return "deny"
    if alert["action"] == "disable":
        # Login verification needs a separate witnessed AD workflow.
        return "hold"
    key = alert["id_alert"]
    with db.transaction():
        if db.get("lab_actions", key):
            return "replay"
        if verdict == "approval" and not consume(db, alert, signed, secret):
            return "approval"
        receipt = dict(
            requested_at=now(),
            reason=reason,
            state="precheck",
            target=alert["target"],
            driver=alert["driver"],
            decision=verdict,
            approval=signed,
        )
        db.put("lab_actions", key, receipt)
        db.log(action=key, **receipt)
    attempted = False
    try:
        driver = factory(target)
        intent = {"restrict": "block_ip", "isolate": "isolate_host"}[alert["action"]]
        if driver.intent != intent or driver.target != target["binding"]:
            raise ValueError("binding")
        driver.precheck()
        receipt["before"] = probe()
        if not all(x is True for x in receipt["before"]) or len(receipt["before"]) != 2:
            raise RuntimeError("baseline")
        receipt.update(state="applying", started=time.time())
        with db.transaction():
            db.put("lab_actions", key, receipt, True)
        attempted = True
        driver.apply()
        receipt["readback"] = driver.readback()
        receipt["during"] = probe()
        receipt["verified"] = receipt["readback"] is True and verified(
            intent, *receipt["during"]
        )
    except Exception as exc:
        receipt.update(state="hold", error=type(exc).__name__)
    finally:
        if attempted:
            receipt["state"] = "reconcile"
            try:
                if driver.rollback():
                    receipt["after"] = probe()
                    if tuple(receipt["after"]) == (True, True):
                        receipt["state"] = (
                            "restored"
                            if receipt.get("verified")
                            else "unverified-restored"
                        )
            except Exception as exc:
                receipt["rollback_error"] = type(exc).__name__
        with db.transaction():
            db.put("lab_actions", key, receipt, True)
            db.log(action=key, **receipt)
    return receipt["state"]
