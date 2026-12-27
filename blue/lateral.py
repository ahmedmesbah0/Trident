"""Log-on graph (M06-02). It finds an account that moves between hosts in a way it never did before.

Hosts are the points and a remote log-on of one account is a line from its source to its destination. The graph learns
every line that is not part of an open or confirmed case. A new log-on is judged together with the other new lines of the
same account in the last ten minutes. Each part of the score is one sentence, so the explanation is the calculation.

Limits: an attacker who waits more than ten minutes between two hosts, or who uses only known host pairs, stays below the
review level. The model opens a case for a person and never starts an action."""

import json
import os
import re
from datetime import timedelta
from math import exp
from uuid import NAMESPACE_URL, uuid5

from .events import instant
from .live import CUTOFF
from .store import now

KIND = "logon_edges"
WINDOW = timedelta(minutes=10)
WEIGHTS = {"path": 1.0, "pair": 0.5, "hop": 1.5}
SCALE = 2.5
RULE, TECHNIQUE = "G-LAT-1", "T1021"


def names():
    """Address to host name, from the two entries each host has in ASSET_MAP."""
    # names(): map addresses to host names — بيحوّل العناوين لأسامي الأجهزة
    assets = json.loads(os.getenv("ASSET_MAP") or "{}")
    numeric = {k for k in assets if re.fullmatch(r"[\d.]+", k)}
    host = {asset: k for k, asset in assets.items() if k not in numeric}
    return {k: host.get(assets[k], k) for k in numeric}


def edge(event):
    """(account, source, destination) of a remote log-on, else None."""
    # edge(): extract a logon edge from an event — بيطلع خط الدخول من الحدث
    if event["source"] not in ("Windows Security", "Linux auth") or event["kind"] not in ("session", "remote"):
        return None
    if not event.get("src_ip") or not event.get("user"):
        return None
    source = names().get(event["src_ip"], event["src_ip"])
    return None if source == event["device"] else (event["user"].casefold(), source, event["device"])


def learned(db, line, at):
    """Known before this window, and not part of a case that somebody may still call an attack."""
    # learned(): known already and not an open case — بيشوف لو الخط معروف ومش جزء من قضية
    if line.get("case"):
        case = db.get("live_cases", line["case"])
        return bool(case) and case["state"] == "benign"
    return instant(line["since"]) < at - WINDOW


def longest(lines):
    """The longest route in time order that never returns to a host."""
    # longest(): longest non-repeating route in time — بيطلع أطول مسار متسلسل من غير تكرار
    routes = []
    for line in sorted(lines, key=lambda x: instant(x["since"])):
        before = [r for r in routes if r[-1] == line["src"] and line["dst"] not in r]
        routes.append(max(before, key=len, default=[line["src"]]) + [line["dst"]])
    return max(routes, key=len, default=[])


def judge(lines, known_pairs):
    """Score of the new lines of one account, with the sentences that add up to it."""
    # judge(): score new lines with the reasons — بيحسب درجة الخطوط الجديدة وأسبابها
    pairs = {(x["src"], x["dst"]) for x in lines} - known_pairs
    route = longest(lines)
    parts = [
        (WEIGHTS["path"] * len(lines), f"{len(lines)} log-on path(s) this account never used before"),
        (WEIGHTS["pair"] * len(pairs), f"{len(pairs)} host pair(s) that no account used before"),
        (WEIGHTS["hop"] * max(0, len(route) - 2), "a chain " + " to ".join(route)),
    ]
    parts = [p for p in parts if p[0]]
    total = sum(p[0] for p in parts)
    return round(1 - exp(-total / SCALE), 4), parts, route


def learn(db):
    """Once, from the log-ons that are already stored."""
    # learn(): seed the graph from stored logons — بيبني الجراف من عمليات الدخول المخزّنة
    if db.get("switch", KIND):
        return
    for source in ("Windows Security", "Linux auth"):
        for e in reversed(db.recent("events", source=source)):
            hop = edge(e)
            if hop:
                old = db.get(KIND, "|".join(hop)) or dict(zip(("user", "src", "dst"), hop), since=e["timestamp_utc"], count=0)
                db.put(KIND, "|".join(hop), dict(old, last=e["timestamp_utc"], count=old["count"] + 1, event=e["event_id"]), True)
    db.put("switch", KIND, dict(at=now()))


def observe(db, event):
    """Adds one log-on to the graph. Returns the ID of the case when it opened or extended one."""
    # observe(): add a logon, open or extend a case — بيضيف دخول ويفتح أو يمدّ قضية
    hop = edge(event)
    if not hop:
        return None
    learn(db)
    key, stamp = "|".join(hop), event["timestamp_utc"]
    at = instant(stamp)
    line = db.get(KIND, key) or dict(zip(("user", "src", "dst"), hop), since=stamp, last=stamp, count=0)
    if not learned(db, line, at) and instant(line["last"]) < at - WINDOW:
        line["since"] = stamp  # the same suspicious path again, much later, is a new episode
    line.update(last=max(line["last"], stamp, key=instant), count=line["count"] + (line.get("event") != event["event_id"]), event=event["event_id"])
    db.put(KIND, key, line, True)

    everything = db.all(KIND)
    old = [x for x in everything if learned(db, x, at)]
    mine = [x for x in everything if x["user"] == hop[0] and x not in old and at - WINDOW <= instant(x["since"]) <= at + WINDOW]
    if line not in mine:
        return None  # a known path adds nothing
    score, parts, route = judge(mine, {(x["src"], x["dst"]) for x in old})
    if score < CUTOFF:
        return None
    mine.sort(key=lambda x: instant(x["since"]))
    evidence = [e for e in (db.get("events", x["event"]) for x in mine) if e]
    running = [c for c in (db.get("live_cases", x["case"]) for x in mine if x.get("case")) if c["state"] in ("open", "investigating") and instant(c["latest"]) >= at - WINDOW]
    past = running[0] if running else None
    case = past["id"] if past else str(uuid5(NAMESPACE_URL, "/".join((RULE, hop[0], mine[0]["since"]))))
    if past and (past["count"], past["score"]) == (len(evidence), score):
        return case  # the same paths again
    db.put("live_cases", case, dict(
        id=case, rule=RULE, technique=TECHNIQUE, source=event["source"], model="logon-graph-1", prompt="aggregate-1", uncertain=True,
        title=f"{RULE} · {TECHNIQUE}", score=score, state=past["state"] if past else "open", opened=past["opened"] if past else now(),
        revision=past["revision"] + 1 if past else 1, start=evidence[0]["timestamp_utc"], latest=evidence[-1]["timestamp_utc"],
        count=len(evidence), evidence=evidence, route=route, metrics=dict(events=len(evidence), failures=0, denials=0, sessions=len(evidence)),
        explanation="Within ten minutes one account showed " + ", ".join(f"{text} (+{n:g})" for n, text in parts) + f". Score {score:.2f} against the {CUTOFF:.2f} review level.",
        reference=dict(WEIGHTS, scale=SCALE), contributing=max(parts)[1],
        brief_local=f"{TECHNIQUE} · One account reached {len({x['dst'] for x in mine})} hosts on new paths. Evidence " + ", ".join(e["event_id"] for e in evidence),
        advice="Ask the owner of the account and check the first host of the chain.",
    ), True)
    for x in mine:
        db.put(KIND, "|".join((x["user"], x["src"], x["dst"])), dict(x, case=case), True)
    db.log(actor="detector", live_case=case, rule=RULE, score=score)
    return case


def picture(db):
    """Points on a circle and lines for the dashboard. A line that is part of a case is marked."""
    # picture(): build nodes and edges for dashboard — بيحضّر النقط والخطوط للداشبورد
    lines = sorted(db.all(KIND), key=lambda x: instant(x["last"]), reverse=True)
    at = instant(now())
    for x in lines:
        x["state"] = "case" if x.get("case") and not learned(db, x, at) else "known" if learned(db, x, at) else "new"
    return dict(hosts=sorted({h for x in lines for h in (x["src"], x["dst"])}), lines=lines)
