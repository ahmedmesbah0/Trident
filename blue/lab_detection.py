"""Review only. No action threshold is inferred from a detection."""

import json
import os
from datetime import timedelta
from uuid import NAMESPACE_URL, uuid5

from .correlation import matches
from .events import instant
from .lateral import observe
from .live import analyze
from .store import now


def text(moment):
    # text(): ISO timestamp with a Z suffix — بيحوّل الوقت لنص ISO وبيحط Z مكان الأوفست
    return moment.isoformat().replace("+00:00", "Z")


WINDOW = 660  # seconds. The longest rule: a 60 s burst plus a 10 minute follow-up.
KEEP = 12  # evidence items per case
# No rule joins two feeds, except the one that reads both firewalls.
TOGETHER = dict.fromkeys(("FortiGate", "OPNsense"), ("FortiGate", "OPNsense"))


def totals(group):
    # totals(): count events by kind — بيعدّ الأحداث ويقسمها فشل وحظر وجلسات
    return dict(
        events=len(group),
        failures=sum(e["kind"] == "failure" for e in group),
        denials=sum(e["kind"] == "denied" for e in group),
        sessions=sum(e["kind"] == "session" for e in group),
    )


def merged(db, rule, group):
    """Add a new match to the unresolved case of the same rule, device, user and source address. True when one exists.

    One attack makes many matches: every root command after a cron change is one. An analyst needs one case."""
    # merged(): fold a new match into an open case — بيلزق الماتش الجديد في كيس مفتوح لنفس القاعدة والجهاز
    last = group[-1]
    for case in db.all("live_cases"):
        end = case["evidence"][-1]
        gap = instant(last["timestamp_utc"]) - instant(case["latest"])
        if (
            case.get("rule") != rule
            or case["state"] not in ("open", "investigating")
            or any(end.get(k) != last.get(k) for k in ("device", "user", "src_ip"))
            or abs(gap.total_seconds()) > WINDOW
        ):
            continue
        known = {e["event_id"] for e in case["evidence"]}
        fresh = [e for e in group if e["event_id"] not in known]
        if fresh and len(known) < KEEP:
            rows = case["evidence"] + fresh[: KEEP - len(known)]
            rows.sort(key=lambda e: instant(e["timestamp_utc"]))
            case.update(
                evidence=rows,
                count=len(rows),
                start=rows[0]["timestamp_utc"],
                latest=rows[-1]["timestamp_utc"],
                metrics=totals(rows),
                revision=case["revision"] + 1,
            )
            db.put("live_cases", case["id"], case, True)
        return True
    return False


def detect(db, event):
    # detect(): window the feeds, run rules, open a case — بيجمع نافذة الأحداث ويشغّل القواعد ويفتح كيس
    # Correlation needs at most a 60 s burst plus a 10 minute follow-up.
    at = instant(event["timestamp_utc"])
    # Read only that window of the feeds a rule can join. With a feed name the database uses its index,
    # so the cost of a record does not grow with the archive or with the other feeds.
    edge = timedelta(seconds=WINDOW + 1)
    rows = [
        r
        for source in TOGETHER.get(event["source"], (event["source"],))
        for r in db.recent("events", since=text(at - edge), until=text(at + edge), source=source)
        if abs((at - instant(r["timestamp_utc"])).total_seconds()) <= WINDOW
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
    for rule, technique, group in matches(rows, limits, admins, event):
        if event not in group:
            continue
        last = group[-1]
        key = str(uuid5(NAMESPACE_URL, rule + last["event_id"]))
        if db.get("live_cases", key) or merged(db, rule, group):
            continue
        notes = {
            "R-NET-1": "High-entropy queries to one parent domain preceded another DNS flow through the lab firewall.",
            "R-WIN-1": "Distinct account failures preceded a session for one affected account.",
            "R-WIN-2": "One account asked for RC4 service tickets of several different services within a minute.",
            "R-NET-2": "The hardware address behind one IP address changed more than once within a minute, as seen by the lab firewall.",
            "R-LIN-1": "A scheduler change preceded a different process by the same audit user.",
            "R-LIN-2": "The sudoers or non-admin privileged execution rule matched.",
            "R-WEB-1": "Several web-application attack requests (SQL injection, XSS, command injection or traversal) came from one address against the web host.",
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
            metrics=totals(group),
            explanation=notes[rule] + " Binary match only.",
            prompt="aggregate-1",
            reference=limits,
            contributing=rule,
            brief_local=f"{technique} · {notes[rule]} Asset tier at ingest {tier}. Evidence {last['event_id']}",
            advice="Review evidence and verify the asset. Action held.",
        )
        db.put("live_cases", key, result)
        db.log(actor="detector", live_case=key, rule=rule)
    observe(db, event)
