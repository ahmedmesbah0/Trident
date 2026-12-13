"""Offline consistency checks for the CNC 411 plan. No live services."""
import json
import re
import unittest
from datetime import datetime
from pathlib import Path
from uuid import UUID

ROOT = Path(__file__).resolve().parents[1]
DATA = json.loads((ROOT / "tests/blue.json").read_text(encoding="utf8"))


class BluePlan(unittest.TestCase):
    def test_scope(self):
        cards = sorted((ROOT / "task").glob("T-*.md"))
        self.assertEqual([p.stem for p in cards], [f"T-{n:04}" for n in range(1, 21)])
        expected = [f"M{m:02}-{n:02}" for m, size in [(1, 6), (5, 4), (6, 5), (7, 4)]
                    for n in range(1, size + 1)]
        ids = re.findall(r"\*\*(M\d\d-\d\d)", "".join(p.read_text(encoding="utf8") for p in cards))
        self.assertCountEqual(ids, expected)

    def test_links(self):
        for folder in ("plan", "task"):
            for p in (ROOT / folder).glob("*.md"):
                for link in re.findall(r"\]\(([^)]+)\)", p.read_text(encoding="utf8")):
                    self.assertTrue((p.parent / link).is_file(), link)

    def test_join(self):
        f, i = DATA["finding"], DATA["incident"]
        for key in ("finding_id", "target_asset", "exercise_run_id"):
            UUID(f[key])
            self.assertEqual(f[key], i[key])
        self.assertEqual(i["target_asset"], DATA["profile"]["asset_id"])
        self.assertTrue(f["verified_poc"])
        self.assertEqual(f["exploit_status"], "verified")
        self.assertEqual(len(DATA["events"]), len(f["chain_steps"]))
        for n, event in enumerate(DATA["events"], 1):
            self.assertEqual(event["tags"]["X-Exercise-Run-ID"], i["exercise_run_id"])
            self.assertEqual(event["host_id"], i["target_asset"])
            self.assertEqual(f["chain_steps"][n-1], dict(order=n, evidence=event["event_id"]))
            self.assertIn(event["event_id"], i["xai"]["evidence"])

    def test_approval(self):
        if DATA["profile"]["criticality_tier"] <= 2:
            self.assertTrue(DATA["incident"]["approval_id"])

    def test_times(self):
        i = DATA["incident"]
        start, detect, contain, recover = [
            datetime.fromisoformat(i[k + "_at"].replace("Z", "+00:00"))
            for k in ("started", "detected", "contained", "recovered")]
        self.assertTrue(start <= detect <= contain <= recover)
        self.assertEqual([d.total_seconds() for d in (detect-start, contain-detect, recover-detect)],
                         [i[k] for k in ("mttd_sec", "mttc_sec", "mttr_sec")])

    def test_metric_example(self):
        truth = [1]*5 + [0]*5
        pred = [1,1,1,0,0,1,0,0,0,0]
        pairs = list(zip(truth, pred))
        tp, tn, fp, fn = [pairs.count(p) for p in [(1,1),(0,0),(0,1),(1,0)]]
        scores = [tp/(tp+fp), tp/(tp+fn), 2*tp/(2*tp+fp+fn),
                  (tp+tn)/len(pairs), fp/(fp+tn)]
        self.assertEqual([round(100*x, 2) for x in scores], [75,60,66.67,70,20])
