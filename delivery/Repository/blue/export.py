"""Project a recorded decision to an incident without inventing missing times."""

from .findings import joined
from .incidents import accept, timing
from .store import now, uid


def publish(db, alert, state):
    # publish(): project an alert decision into an incident record — بيحوّل قرار الإنذار لسجل حادثة
    key = alert["id"]
    previous = db.get("latest", key)
    if previous and previous["residual_status"] == state:
        return
    tags = db.get("tags", alert["events"][0]["event_id"]) or {}
    run = tags.get("X-Exercise-Run-ID") or key
    references = [e["event_id"] for e in alert["events"]]
    finding = next(
        (
            f
            for f in db.all("findings")
            if f["exercise_run_id"] == run
            and f["target_asset"] == alert["target"]
            and f["mitre_technique_id"] == alert["technique"]
            and joined(db, f)
            and all(step["evidence"] in references for step in f["chain_steps"])
        ),
        None,
    )
    receipt = db.get("actions", key) or {}
    approved = receipt.get("approval") or {}
    p = previous or dict(
        schema_version="1.0",
        incident_id=uid(),
        revision=0,
        target_asset=alert["target"],
        exercise_run_id=run,
        mitre_technique_id=alert["technique"],
        finding_id=finding["finding_id"] if finding else None,
        started_at=None,
        detected_at=alert["detected_at"],
        contained_at=None,
        recovered_at=None,
        containment_action="simulated " + alert["action"] if receipt else "none",
        approval_id=approved.get("token", {}).get("id"),
        xai=dict(evidence=references, reason=alert["brief"]["text"], alert_id=key),
    )
    p.update(revision=p["revision"] + 1, residual_status=state)
    if state == "verified":
        p["contained_at"] = now()
    if state == "restored":
        p["recovered_at"] = now()
    p.update(timing(p))
    if accept(db, p) != 201:
        raise ValueError("Could not queue decision")
    db.put("latest", key, p, True)
