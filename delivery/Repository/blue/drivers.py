import time

from .policy import consume, decide


class Recorder:
    def __init__(self, db, key):
        # __init__(): hold the db handle and key — بيمسك قاعدة البيانات والمفتاح
        self.db = db
        self.key = key

    def read(self):
        # read(): read simulated machine state — بيقرا حالة الماكينة المحاكاة
        return self.db.get("machine", self.key) or "healthy"

    def apply(self, state):
        # apply(): write new machine state — بيكتب حالة الماكينة الجديدة
        self.db.put("machine", self.key, state, True)

    def rollback(self, before):
        # rollback(): restore the previous state — بيرجّع الحالة اللي قبلها
        self.apply(before)
        return self.read() == before


def execute(db, a, secret, signed=None, threshold=None, fault=None, ttl=60):
    # execute(): run the action after policy verdict — بينفّذ الإجراء بعد حكم السياسة
    verdict, reason = decide(a, threshold)
    key = a["id"]
    if db.get("actions", key):
        return "replay"
    if verdict == "approval" and not consume(db, a, signed, secret):
        return "approval"
    if verdict not in ("auto", "approval"):
        return verdict
    machine = a["driver"] + ":" + a["target"]
    d = Recorder(db, machine)
    before = d.read()
    if before != "healthy":
        return "hold"
    d.apply(a["action"])
    after = None if fault == "readback" else d.read()
    state = "verified" if after == a["action"] and fault != "timeout" else "reconcile"
    receipt = dict(
        machine=machine,
        before=before,
        after=after,
        state=state,
        action=a["action"],
        expires=time.time() + ttl,
        approval=signed,
        actor="approver" if signed else "policy",
        reason=reason,
        version=a["version"],
        alert=key,
    )
    db.put("actions", key, receipt)
    db.log(**receipt)
    return state


def reconcile(db):
    # reconcile(): expire and restore due actions — بيرجّع الإجراءات اللي خلص وقتها
    from .export import publish

    for r in db.all("actions"):
        if r["state"] == "restored":
            continue
        d = Recorder(db, r["machine"])
        if r["state"] == "reconcile" and d.read() == r["action"]:
            r["state"] = "verified"
        if (
            r["expires"] <= time.time()
            and d.read() == r["action"]
            and d.rollback(r["before"])
        ):
            r.update(state="restored", health=d.read())
        if r != db.get("actions", r["alert"]):
            db.put("actions", r["alert"], r, True)
            db.log(**r)
            alert = db.get("alerts", r["alert"])
            if alert and db.get("latest", r["alert"]):
                alert.update(state=r["state"], reason="Fixture readback: " + d.read())
                db.put("alerts", alert["id"], alert, True)
                publish(db, alert, r["state"])
