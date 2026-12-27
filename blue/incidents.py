import time

import httpx
from jsonschema import ValidationError, validate

from .events import instant
from .findings import joined
from .profiles import contract


def timing(p):
    # timing(): MTTD / MTTC / MTTR in seconds — بيحسب أزمنة الاكتشاف والاحتواء والتعافي بالثواني
    times = [
        instant(p[k]) if p[k] is not None else None
        for k in ("started_at", "detected_at", "contained_at", "recovered_at")
    ]
    known = [t for t in times if t]
    if known != sorted(known):
        raise ValueError("Clock order")
    return {
        k: (b - a).total_seconds() if a and b else None
        for k, a, b in [
            ("mttd_sec", times[0], times[1]),
            ("mttc_sec", times[1], times[2]),
            ("mttr_sec", times[1], times[3]),
        ]
    }


def key(p):
    # key(): incident id joined with revision — بيركّب مفتاح من رقم الحادثة ورقم المراجعة
    return p["incident_id"] + ":" + str(p["revision"])


def accept(db, p, receiver=False):
    # accept(): validate then store the incident — بيتأكد من الحادثة وبيخزّنها وبيحط نسخة في الأوت بوكس
    try:
        validate(p, contract("incident"))
        if any(p[k] != v for k, v in timing(p).items()):
            return 422
    except (ValueError, ValidationError, KeyError, TypeError):
        return 422
    k = key(p)
    code = db.put("receipts" if receiver else "incidents", k, p)
    if code == 201 and not receiver:
        db.put("outbox", k, dict(payload=p, state="pending", tries=0, next=0))
    if code == 409:
        db.log(conflict=k)
    return code


def links(db, p):
    # links(): a real finding backs this incident — بيتأكد إن الحادثة متربطة بفَيندينج موجود فعلاً
    f = db.get("findings", p["finding_id"])
    return bool(
        f
        and all(
            f[k] == p[k]
            for k in ("target_asset", "exercise_run_id", "mitre_technique_id")
        )
        and joined(db, f)
        and all(s["evidence"] in p["xai"]["evidence"] for s in f["chain_steps"])
    )


def flush(db, client=None, clock=time.time):
    # flush(): deliver pending outbox with backoff — بيبعت رسايل الأوت بوكس المعلّقة وبيعيد المحاولة بتأخير
    for o in db.all("outbox"):
        if o["state"] != "pending" or o["next"] > clock():
            continue
        p = o["payload"]
        if p["finding_id"] and not links(db, p):
            continue
        try:
            code = (
                client.post("/api/v1/incidents", json=p, timeout=2).status_code
                if client
                else accept(db, p, True)
            )
        except httpx.HTTPError:
            code = 503
        o["tries"] += 1
        o.update(
            code=code,
            state="delivered"
            if code in (200, 201)
            else "pending"
            if code >= 500 or code in (408, 429)
            else "review",
            next=clock() + min(300, 2 ** min(o["tries"], 9)),
        )
        db.put("outbox", key(p), o, True)


def mitigation(original, retest):
    # mitigation(): verified only if the retest is clean — بيقول اتصلّح ولا لأ حسب نتيجة إعادة الاختبار
    return (
        "verified"
        if original.get("verified_poc")
        and original.get("chain_steps")
        and all(
            original.get(k) == retest.get(k)
            for k in ("finding_id", "target_asset", "chain_steps")
        )
        and all(retest.get(k) is True for k in ("authorized", "blocked", "healthy"))
        else "unresolved"
    )
