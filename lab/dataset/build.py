"""On blue-soc, against the dataset store: joins the plan with what the SOC really stored.

build.py PLAN START LOG... prints the manifest for evaluate_lab.py. START is the epoch of minute 0, LOG holds the step times of the machines.
A window is one feed of one device in one UTC minute, and it takes every record of that minute, background included.
A run is left out, and reported, when a step ran in another minute, was not run, or left no record."""
import json
import os
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone

from blue.live import minute
from blue.store import Store

DEVICE = {"Windows Security": "DC01", "Linux auditd": "LIN02"}


def main(plan, start, logs):
    done = defaultdict(list)
    for path in logs:
        for line in open(path, encoding="utf-8-sig"):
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
                begin = start + 60 * m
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
    main(json.load(open(sys.argv[1])), int(sys.argv[2]), sys.argv[3:])
