import hmac
import time

from .lab import assets, protected
from .profiles import fresh
from .store import encode, uid

actions = {
    "linux": "isolate",
    "ad": "disable",
    "windows": "isolate",
    "fortigate": "restrict",
    "cisco": "restrict",
    "opnsense": "restrict",
    "proxmox": "isolate",
}


def guard(a, p, inventory):
    """Checks no human and no score can override. Returns a verdict or None."""
    # guard(): hard checks no one can override, returns a verdict or None — فحوصات صارمة محدش يقدر يتخطاها
    if not p or str(p.get("role", "")).lower() in protected or p.get("protected"):
        return "deny", "Protected or outside lab"
    if inventory is not None and (
        p.get("role") not in {"linux", "client", "test_user", "red"}
        or p.get("criticality_tier") not in (1, 2, 3, 4)
    ):
        return "deny", "Protected or outside lab"
    if a.get("driver") not in actions or actions[a["driver"]] != a["action"]:
        return "hold", "Unknown intent"
    if (
        not fresh(a["context"])
        or a["context"]["profile"]["asset_id"] != a["target"]
        or a["context"]["profile"]["criticality_tier"] != p["criticality_tier"]
    ):
        return "hold", "Refresh profile"
    return None


def confirmed(a, inventory):
    """An analyst confirmed the case, so a second person decides. Never automatic."""
    # confirmed(): analyst confirmed, approver must sign — المحلل أكّد ولازم موافق يوقّع
    return guard(a, inventory.get(a["target"]), inventory) or (
        "approval",
        "Analyst confirmed the case. A separate approver must sign.",
    )


def automatic(a, inventory, confidence, threshold):
    """M07-02 for a case that a correlation rule opened. `confidence` is the measured precision of that rule."""
    # automatic(): auto-decide for a rule-opened case — بياخد قرار أوتوماتيك لقضية فتحتها قاعدة
    p = inventory.get(a["target"])
    blocked = guard(a, p, inventory)
    if blocked:
        return blocked
    if a["action"] != "restrict":
        return "approval", "High-impact action. A person must approve."
    if p["criticality_tier"] <= 2:
        return "approval", "Tier 1 or 2 asset. A person must approve."
    if confidence is None or threshold is None:
        return "approval", "The rule has no measured precision. A person must approve."
    if not 1 >= confidence >= threshold > 0:
        return "approval", f"Measured precision {confidence:.2f} is below {threshold:.2f}. A person must approve."
    return "auto", f"Reversible block on a tier {p['criticality_tier']} asset. Measured precision {confidence:.2f}, required {threshold:.2f}."


def decide(a, threshold=None, *, inventory=None):
    # decide(): full verdict for an action — بيطلع الحكم الكامل على الإجراء
    p = (assets if inventory is None else inventory).get(a["target"])
    blocked = guard(a, p, inventory)
    if blocked:
        return blocked
    if (
        not a["visible"]
        or not a["brief"]["supported"]
        or a["uncertain"]
        or not a["rule"]
        or threshold is None
        or not 1 >= a["confidence"] >= threshold >= 0
    ):
        return "hold", "Insufficient corroboration or no validated response threshold"
    if p["criticality_tier"] <= 2 or a["action"] != "restrict":
        return "approval", "Human confirmation required"
    return "auto", "Reversible restriction"


def sign(a, actor, secret, lifetime=120):
    # sign(): approver signs an action token — الموافق بيوقّع توكن الإجراء
    if actor != "approver":
        raise PermissionError
    token = dict(
        actor=actor,
        id=uid(),
        expires=time.time() + lifetime,
        account=a.get("account"),
        **{k: a[k] for k in ("id_alert", "target", "action", "driver", "version")},
    )
    return dict(
        token=token,
        signature=hmac.digest(secret.encode(), encode(token).encode(), "sha256").hex(),
    )


def consume(db, a, signed, secret):
    # consume(): verify and burn the signed token — بيتأكد من التوكن ويستهلكه مرة واحدة
    if not signed:
        return False
    t = signed["token"]
    expected = hmac.digest(secret.encode(), encode(t).encode(), "sha256").hex()
    return (
        hmac.compare_digest(expected, signed["signature"])
        and t["actor"] == "approver"
        and t["version"] == a["version"] == "policy-1"
        and t["expires"] > time.time()
        and all(t[k] == a[k] for k in ("id_alert", "target", "action", "driver"))
        and t.get("account") == a.get("account")
        and db.put("used", t["id"], t) == 201
    )
