"""On blue-soc, against the dataset store: joins the plan with what the SOC really stored.

build.py PLAN FOLDER prints the manifest for evaluate_lab.py. FOLDER has, for each platform, PLATFORM.json (what the machine received,
with the epoch of its minute 0) and PLATFORM.log (when each step really ran).
A window is one feed of one device in one UTC minute, and it takes every record of that minute, background included.
A run is left out, and reported, when a step ran in another minute, was not run, or left no record."""
import json
import os
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from blue.live import minute
from blue.store import Store

DEVICE = {"Windows Security": "DC01", "Linux auditd": "LIN02"}


def main(plan, folder):
    # main(): evaluation manifest — بيطابق الخطة بالأحداث المسجّلة وبيستبعد التشغيلات الناقصة أو المتأخرة عن دقيقتها
    done, start = defaultdict(list), {}
    for p in {r["platform"] for r in plan["runs"]}:
        start[p] = json.loads((folder / f"{p}.json").read_text())["start"]
        for line in (folder / f"{p}.log").read_text(encoding="utf-8-sig").splitlines():
            if line.startswith("{"):
                s = json.loads(line)
                done[s["run"], s["minute"]].append(s)
    db = Store(os.environ["DATABASE_URL"])
    manifest, left = [], []
    with db.transaction():
        rows = defaultdict(list)
        for source in {r["source"] for r in plan["runs"]}:
            for e in db.recent("events", source=source):
                if e["device"] == DEVICE.get(source, e["device"]):
                    rows[source, minute(e)].append(e)
        for r in plan["runs"]:
            windows, why = [], None
            for i, steps in enumerate(r["steps"]):
                m = r["start"] + i
                begin = start[r["platform"]] + 60 * m
                ran = done[r["run"], m]
                found = rows[r["source"], datetime.fromtimestamp(begin, timezone.utc).isoformat()]
                if len(ran) != len(steps):
                    why = f"{len(ran)} of {len(steps)} steps ran"
                elif any(not begin <= s["start"] <= s["end"] < begin + 60 for s in ran):
                    why = "a step crossed the minute"
                elif not found:
                    why = "no record"
                windows.append(dict(run=r["run"], split=r["split"], label=r["label"], variant=r["variant"], platform=r["platform"],
                                    event_ids=[e["event_id"] for e in found]))
            if why:
                left.append(dict(run=r["run"], split=r["split"], label=r["label"], variant=r["variant"], reason=why))
                continue
            manifest += windows
            for w in windows:
                for key in w["event_ids"]:
                    db.put("tags", key, {"X-Exercise-Run-ID": r["run"], "X-Attack-Stage": r["variant"]})
    print(json.dumps(manifest))
    print(len(manifest), "windows", dict(Counter((w["split"], w["label"]) for w in manifest)), "left out", json.dumps(left), file=sys.stderr)


if __name__ == "__main__":
    main(json.load(open(sys.argv[1])), Path(sys.argv[2]))
