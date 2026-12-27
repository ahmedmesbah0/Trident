"""Additional checks for high-risk decision and provenance boundaries."""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

import httpx

from blue.brief import explain
from blue.drivers import execute, reconcile
from blue.events import features
from blue.export import publish
from blue.incidents import flush
from blue.lab import sample
from blue.pipeline import demo
from blue.policy import sign
from blue.store import Store


class Boundaries(TestCase):
    def test_citation_required(self):
        # test_citation_required(): brief supported only when every event is cited — بيتأكد إن البريف مايتدعمش غير لما كل الأحداث يتعملها مرجعية
        events = sample["events"]
        for count in (0, 1, 2):

            def generator(request):
                # generator(): mock LLM reply carrying N citations — بيرجّع رد الموديل المزيّف وفيه N مرجع
                return httpx.Response(
                    200,
                    json={
                        "response": " ".join(e["event_id"] for e in events[:count]),
                        "prompt_eval_count": 192,
                        "eval_count": 40,
                    },
                )

            with httpx.Client(
                transport=httpx.MockTransport(generator), base_url="http://fixture"
            ) as client:
                brief = explain(
                    "T1053", sample["profile"], events, features(events), client
                )
                self.assertEqual(brief["supported"], count == 2)
                self.assertEqual("suggestion" in brief, count == 2)

    def test_policy_binding(self):
        # test_policy_binding(): signature bound to its own target — بيتأكد إن التوقيع مربوط بهدفه وبيترفض لو الهدف اتغيّر
        with (
            TemporaryDirectory() as tmp,
            Store(str(Path(tmp) / "lab.db")).transaction() as db,
        ):
            demo(db)
            a = next(a for a in db.all("alerts") if a["driver"] == "linux")
            signed = sign(a, "approver", "fixture")
            signed["token"]["target"] = "unrelated"
            self.assertEqual(execute(db, a, "fixture", signed, 1), "approval")
            self.assertEqual(db.all("actions"), [])

    def test_revision_history(self):
        # test_revision_history(): receipts walk verified then restored — بيتأكد إن سجل الإيصالات بيمشي من التحقق للاسترجاع
        with (
            TemporaryDirectory() as tmp,
            Store(str(Path(tmp) / "lab.db")).transaction() as db,
        ):
            demo(db)
            a = next(a for a in db.all("alerts") if a["driver"] == "linux")
            signed = sign(a, "approver", "fixture")
            state = execute(db, a, "fixture", signed, 1, ttl=0)
            publish(db, a, state)
            reconcile(db)
            flush(db)
            revisions = [
                r
                for r in db.all("receipts")
                if r["incident_id"] != sample["incident"]["incident_id"]
            ]
            self.assertEqual(
                [r["residual_status"] for r in revisions], ["verified", "restored"]
            )
            self.assertIsNone(revisions[1]["mttd_sec"])
            self.assertIsNotNone(revisions[1]["mttr_sec"])
            self.assertEqual(
                revisions[1]["finding_id"], sample["finding"]["finding_id"]
            )

    def test_auto_fixture_only(self):
        # test_auto_fixture_only(): auto response runs in fixture mode only — بيتأكد إن الرد الأوتوماتيك يشتغل في وضع الاختبار بس
        with (
            TemporaryDirectory() as tmp,
            Store(str(Path(tmp) / "lab.db")).transaction() as db,
        ):
            demo(db)
            a = next(a for a in db.all("alerts") if a["driver"] == "fortigate")
            self.assertEqual(a["state"], "hold")
            self.assertEqual(
                execute(db, a, "fixture", threshold=0.8, ttl=0), "verified"
            )
            self.assertEqual(execute(db, a, "fixture", threshold=0.8), "replay")
            reconcile(db)
            self.assertEqual(db.get("actions", a["id"])["health"], "healthy")
