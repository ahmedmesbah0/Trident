from .baseline import scenario, scores
from .brief import explain
from .evaluation import tune
from .events import features, ingest
from .findings import receive
from .incidents import accept, flush
from .lab import sample
from .policy import actions, decide
from .profiles import lookup
from .rules import match, windows
from .store import now, uid


def detect(db, events, visible=True, threshold=None, llm=None):
    groups = list(windows(events))
    if not groups:
        return []
    cutoff, _ = tune()
    result = []
    for seq, score in zip(groups, scores([features(s) for s in groups])):
        signal = match(seq)
        if not signal and (cutoff is None or score < cutoff):
            continue
        rule, tech = signal or ("", "unknown")
        key = rule + "-" + seq[0]["event_id"]
        if db.get("seen", key):
            continue
        ctx = lookup(seq[0]["host_id"])
        p = ctx["profile"] or {}
        tier = p.get("criticality_tier")
        driver = {"LIN-01": "linux", "WIN-01": "ad", "NET-01": "fortigate"}.get(
            rule, "linux"
        )
        ident = uid()
        a = dict(
            id=ident,
            detected_at=now(),
            id_alert=ident,
            rule=rule,
            technique=tech,
            target=seq[0]["host_id"],
            events=seq,
            score=score,
            confidence=1 if signal else 0,
            visible=visible,
            uncertain=not signal,
            context=ctx,
            hostname=p.get("hostname", "unknown"),
            tier=tier,
            severity={1: "critical", 2: "high", 3: "medium", 4: "low"}.get(
                tier, "unknown"
            ),
            brief=explain(tech, p, seq, features(seq), llm),
            driver=driver,
            action=actions[driver],
            version="policy-1",
        )
        a["state"], a["reason"] = decide(a, threshold)
        if a["state"] == "auto":
            a.update(state="hold", reason="Console automation disabled")
        db.put("seen", key, ident)
        db.put("alerts", ident, a)
        db.log(alert=ident, state=a["state"], reason=a["reason"])
        result.append(a)
    return result


def demo(db):
    for existing in db.all("alerts"):
        if "detected_at" not in existing:
            existing["detected_at"] = min(
                log["at"]
                for log in db.all("audit")
                if log.get("alert") == existing["id"]
            )
            db.put("alerts", existing["id"], existing, True)
    # Explicit synthetic approval rehearsal. No automatic execution.
    for seq in [sample["events"], scenario("windows"), scenario("network")]:
        for e in seq:
            ingest(db, e)
    detect(db, db.all("events"), threshold=1)
    receive(db, sample["finding"])
    # Historical completed exercise is independent of pending analyst decisions.
    accept(db, sample["incident"])
    flush(db)


if __name__ == "__main__":
    from .store import Store

    with Store().transaction() as db:
        demo(db)
        print(
            {
                "mode": "fixture",
                "alerts": len(db.all("alerts")),
                "receipts": len(db.all("receipts")),
            }
        )
