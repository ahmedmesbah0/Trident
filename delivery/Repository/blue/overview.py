"""Read-only dashboard projection. Never feed display filters into the detector."""

import json
import os
from collections import Counter
from pathlib import Path
from datetime import timedelta
from math import cos, hypot, pi, sin
from urllib.parse import urlencode

from jinja2 import Environment, FileSystemLoader

from .containment import INTENTS, inventory, paused, precision, settings
from .events import instant
from .lateral import picture
from .store import now
from .usage import summary

template = Environment(loader=FileSystemLoader(str(Path(__file__).parent)), autoescape=True).get_template(
    "overview.html"
)
VIEWS = {
    "overview": "Overview",
    "events": "Live logs",
    "network": "Network",
    "movement": "Account movement",
    "incidents": "Alerts",
    "detection": "Detection quality",
    "mitre": "MITRE ATT&CK",
    "ai": "AI analysis",
    "response": "Response",
    "sources": "Data sources",
    "reports": "Reports",
    "settings": "Settings",
}
PERIMETER = ("FortiGate", "OPNsense")


def drawing(graph):
    """Places the hosts on an ellipse and joins the lines of all accounts between two hosts to one arrow."""
    # drawing(): lay hosts on an ellipse and merge arrows — بيوزّع الأجهزة على بيضاوي ويدمج خطوط الحسابات لسهم واحد
    hosts = graph["hosts"]
    spot = {
        h: (round(320 + 240 * cos(2 * pi * i / len(hosts) - pi / 2)), round(200 + 145 * sin(2 * pi * i / len(hosts) - pi / 2)))
        for i, h in enumerate(hosts)
    }
    rank, arrows = {"known": 0, "new": 1, "case": 2}, {}
    for line in graph["lines"]:
        arrow = arrows.setdefault((line["src"], line["dst"]), dict(src=line["src"], dst=line["dst"], state="known", users=[]))
        arrow["users"].append(line["user"])
        arrow["state"] = max(arrow["state"], line["state"], key=rank.get)
    for (src, dst), arrow in arrows.items():
        (x1, y1), (x2, y2) = spot[src], spot[dst]
        dx, dy = x2 - x1, y2 - y1
        size = hypot(dx, dy)
        ux, uy = dx / size, dy / size
        # A small bend keeps the two directions between the same hosts apart.
        arrow["d"] = (
            f"M{x1 + 12 * ux:.0f} {y1 + 12 * uy:.0f} Q{(x1 + x2) / 2 - 26 * uy:.0f} {(y1 + y2) / 2 + 26 * ux:.0f}"
            f" {x2 - 13 * ux:.0f} {y2 - 13 * uy:.0f}"
        )
    return dict(
        graph,
        points=[dict(name=h, x=x, y=y) for h, (x, y) in spot.items()],
        arrows=sorted(arrows.values(), key=lambda a: rank[a["state"]]),
    )


def dashboard(db, actor, rows, cases, view, q, source, kind, span, offset, csrf=""):
    # dashboard(): build the read-only view model for the template — بيحضّر كل بيانات الصفحة للعرض من غير ما يمسّ الكاشف
    if view not in VIEWS:
        view = "overview"
    if span not in (30, 360, 1440):
        span = 30
    stamp = now()
    clock = instant(stamp)
    rows = sorted(rows, key=lambda r: instant(r["timestamp_utc"]), reverse=True)
    # Totals come from the database. `rows` holds only the newest records of each source.
    grouped = db.tally("events", "source", "kind")
    counts, categories = Counter(), Counter()
    for (name, category), n in grouped.items():
        counts[name] += n
        if view != "network" or name in PERIMETER:
            categories[category] += n
    scores = {s["source"]: s for s in db.all("feed_scores")}
    feeds = []
    for name in dict.fromkeys(["Linux auth", *PERIMETER, *sorted(counts)]):
        contact = db.get("feed_contact", name)
        age = (clock - instant(contact["at"])).total_seconds() if contact else None
        state = (
            "No data"
            if not counts[name]
            else "Unknown"
            if age is None
            else "Recent"
            if 0 <= age < 150
            else "Quiet"
        )
        score = scores.get(name)
        feeds.append(
            dict(
                name=name,
                total=counts[name],
                state=state,
                score=score,
                last=contact["at"] if contact else None,
                collector=contact.get("collector") if contact else None,
            )
        )
    if view == "network":
        feeds = [f for f in feeds if f["name"] in PERIMETER]
        rows = [r for r in rows if r["source"] in PERIMETER]
        cases = [c for c in cases if c["source"] in PERIMETER]
    terms = q.strip().casefold()
    kinds = sorted({r["kind"] for r in rows})
    filtered = [
        r
        for r in rows
        if (not source or r["source"] == source)
        and (not kind or r["kind"] == kind)
        and (
            not terms
            or any(
                terms in str(r.get(k) or "").casefold()
                for k in (
                    "source",
                    "device",
                    "src_ip",
                    "dst_ip",
                    "user",
                    "process",
                    "event_id",
                    "kind",
                    "raw_log",
                )
            )
        )
    ]
    focus = filtered if view in ("events", "network") else rows
    last = instant(focus[0]["timestamp_utc"]) if focus else clock
    end = last.replace(second=0, microsecond=0) + timedelta(minutes=1)
    start = end - timedelta(minutes=span)
    width = span * 60 // 30
    bins = [0] * 30
    for row in focus:
        index = int((instant(row["timestamp_utc"]) - start).total_seconds() // width)
        if 0 <= index < 30:
            bins[index] += 1
    chart = [
        dict(
            count=n, time=(start + timedelta(seconds=i * width)).strftime("%d %b %H:%M")
        )
        for i, n in enumerate(bins)
    ]
    active = [c for c in cases if c["state"] not in ("benign", "resolved")]
    stats = dict(
        stored=sum(categories.values()),
        loaded=len(rows),
        sessions=categories["session"],
        failures=categories["failure"],
        active=len(active),
        incidents=len(cases),
        quarantine=db.sql(
            "select count(*) from records where kind='quarantine'"
        ).fetchone()[0],
    )
    report = dict(
        as_of=stamp,
        totals=stats,
        by_category=dict(categories),
        sources=[{k: f[k] for k in ("name", "total", "state", "last")} for f in feeds],
        incident_states=dict(Counter(c["state"] for c in cases)),
        techniques=dict(Counter(c.get("technique") or "Unmapped" for c in cases)),
    )
    size = 25
    offset = min(
        max(0, offset) // size * size, max(0, len(filtered) - 1) // size * size
    )

    def link(**changes):
        # link(): build a /telemetry query URL — بيركّب رابط الفلاتر الحالية مع أي تغيير جديد
        params = dict(
            view=view, span=span, q=q, source=source, kind=kind, offset=offset
        )
        params.update(changes)
        return "/telemetry?" + urlencode({k: v for k, v in params.items() if v})

    def results(name):
        # results(): load a JSON eval file if present — بيقرا ملف نتائج JSON ويرجّع None لو مش موجود
        try:
            return json.loads((Path(__file__).parent.parent / name).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    evaluation, labelled = results("evaluation-v2.json"), results("evaluation-lab.json")
    ai = [
        dict(name=n, key=n.upper() + "_API_KEY", ready=bool(os.getenv(n.upper() + "_API_KEY")),
             model=os.getenv(n.upper() + "_MODEL") or "Provider default")
        for n in ("gemini", "openrouter")
    ]
    mitre = {}
    for c in cases:
        mitre.setdefault(c.get("technique") or "Unmapped", []).append(c)
    hints = Counter(r["mitre_hint"] for r in rows if r.get("mitre_hint"))
    return template.render(
        ai=ai, evaluation=evaluation, labelled=labelled, mitre=mitre, hints=hints, provider=(os.getenv("AI_PROVIDER") or "openrouter").lower(),
        actor=actor,
        csrf=csrf,
        usage=summary(db),
        graph=drawing(picture(db)) if view == "movement" else None,
        reach={INTENTS[i][2]: [t["device"] for t in inventory().values() if i in t["can"]] for i in INTENTS},
        automatic=dict(settings(), paused=paused(db), **precision()),
        containments=sorted(
            db.all("containments"), key=lambda r: r["requested_at"], reverse=True
        ),
        view=view,
        views=VIEWS,
        clock=clock,
        feeds=feeds,
        stats=stats,
        report=report,
        active=active,
        cases=cases,
        categories=categories,
        chart=chart,
        maximum=max(max(bins), 1),
        volume=sum(bins),
        span=span,
        start=start,
        end=end,
        recent=filtered[offset : offset + size]
        if view in ("events", "network")
        else rows[:8],
        q=q,
        source=source,
        kind=kind,
        kinds=kinds,
        offset=offset,
        size=size,
        total=len(filtered),
        instant=instant,
        link=link,
        has_data=bool(focus),
    )
