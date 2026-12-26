"""Review only. No action threshold is inferred from a detection."""

import json
import os
from datetime import timedelta
from uuid import NAMESPACE_URL, uuid5

from .correlation import matches
from .events import instant
from .live import analyze
from .store import now


def text(moment):
    return moment.isoformat().replace("+00:00", "Z")


def detect(db, event):
    # Correlation needs at most a 60 s burst plus a 10 minute follow-up.
    at = instant(event["timestamp_utc"])
    # Read only that window so ingest cost does not grow with the archive.
    edge = timedelta(seconds=661)
    rows = [
        r
        for r in db.recent("events", since=text(at - edge), until=text(at + edge))
        if abs((at - instant(r["timestamp_utc"])).total_seconds()) <= 660
    ]
    analyze(
        db,
        [r for r in rows if r["source"] == event["source"]],
        {
            event["source"]: {
                instant(event["timestamp_utc"])
                .replace(second=0, microsecond=0)
                .isoformat()
            }
        },
    )
    limits = json.loads(os.getenv("RULE_LIMITS") or "{}")
    admins = set(filter(None, os.getenv("ADMIN_AUIDS", "").split(",")))
    for rule, technique, group in matches(rows, limits, admins):
        if event not in group:
            continue
        last = group[-1]
        key = str(uuid5(NAMESPACE_URL, rule + last["event_id"]))
        if db.get("live_cases", key):
            continue
        notes = {
            "R-NET-1": "High-entropy queries to one parent preceded a second firewall DNS flow.",
            "R-WIN-1": "Distinct account failures preceded a session for one affected account.",
            "R-LIN-1": "A scheduler change preceded a different process by the same audit user.",
            "R-LIN-2": "The sudoers or non-admin privileged execution rule matched.",
        }
        tier = last.get("criticality_tier") or "unknown"
        result = dict(
            id=key,
            revision=1,
            opened=now(),
            state="open",
            source=last["source"],
            title=rule + " · " + technique,
            rule=rule,
            technique=technique,
            score=1,
            uncertain=True,
            model="ordered-rule-1",
            start=group[0]["timestamp_utc"],
            latest=last["timestamp_utc"],
            count=len(group),
            evidence=group,
            metrics=dict(
                events=len(group),
                failures=sum(e["kind"] == "failure" for e in group),
                denials=sum(e["kind"] == "denied" for e in group),
                sessions=sum(e["kind"] == "session" for e in group),
            ),
            explanation=notes[rule] + " Binary match only.",
            prompt="aggregate-1",
            reference=limits,
            contributing=rule,
            brief_local=f"{technique} · {notes[rule]} Asset tier at ingest {tier}. Evidence {last['event_id']}",
            advice="Review evidence and verify the asset. Action held.",
        )
        db.put("live_cases", key, result)
        db.log(actor="detector", live_case=key, rule=rule)
