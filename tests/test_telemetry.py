import json
import tempfile
import unittest
from pathlib import Path

import httpx
from fastapi.testclient import TestClient
from pydantic import ValidationError

from blue import web
from blue.baseline import forest_scores
from blue.evaluation import evaluate, predictions, tune
from blue.router import Summary, complete
from blue.store import Store, now
from blue.telemetry import Observation
from collect import firewall, record


class Integration(unittest.TestCase):
    def test_router_request(self):
        # test_router_request(): router request — بيراجع بيانات الطلب والتحقق من الرد
        payload = Summary(technique="T1053", count=2, features=[0, 1, 0, 1])
        for candidate in ["Missing reference [E1]", "Review [E1] [E2]"]:

            def respond(req):
                # respond(): mock provider — بيفحص الطلب ويرجع رد تجريبي
                self.assertEqual(
                    str(req.url), "https://openrouter.ai/api/v1/chat/completions"
                )
                d = json.loads(req.content)
                self.assertEqual(d["model"], "openrouter/free")
                self.assertEqual(req.headers["authorization"], "Bearer temporary")
                return httpx.Response(
                    200,
                    json=dict(
                        choices=[dict(message=dict(content=candidate))],
                        usage=dict(prompt_tokens=100, completion_tokens=6),
                    ),
                )

            with httpx.Client(transport=httpx.MockTransport(respond)) as c:
                if "[E2]" in candidate:
                    self.assertEqual(
                        complete(payload, c, "temporary", "openrouter/free")[
                            "suggestion"
                        ],
                        candidate,
                    )
                else:
                    with self.assertRaises(ValueError):
                        complete(payload, c, "temporary", "openrouter/free")
        with self.assertRaises(ValidationError):
            Summary(**payload.model_dump(), raw_log="prohibited")

    def test_live_feed(self):
        # test_live_feed(): live feed — بيراجع صلاحيات الإرسال والعرض ومنع تكرار القراءات
        original = web.db
        self.addCleanup(setattr, web, "db", original)
        with tempfile.TemporaryDirectory() as tmp:
            web.db = Store(str(Path(tmp) / "test.db"))
            with TestClient(web.app) as c:
                url = "/api/v1/telemetry"
                analyst = ("analyst", web.password("analyst"))
                auth = ("collector", web.password("collector"))
                row = record("Ubuntu auth", now(), "cursor", 5, "session")
                self.assertEqual(c.post(url, auth=analyst, json=[row]).status_code, 403)
                self.assertEqual(
                    c.post(url, auth=auth, json=[dict(row, user="raw")]).status_code,
                    422,
                )
                self.assertEqual(c.post(url, auth=auth, json=[row]).json()["new"], 1)
                self.assertEqual(
                    c.post(url, auth=auth, json=[row]).json()["duplicates"], 1
                )
                self.assertIn("Ubuntu auth", c.get("/telemetry", auth=analyst).text)
                self.assertEqual(c.get("/telemetry", auth=auth).status_code, 403)
                with web.db.transaction():
                    self.assertEqual(len(web.db.all("alerts")), 3)
                    self.assertEqual(len(web.db.all("observations")), 1)

    def test_firewall_redaction(self):
        # test_firewall_redaction(): firewall privacy — بيتأكد إن الأسرار بتتشال ونوع الحدث بيفضل سليم
        for vendor, line, kind in [
            ("FortiGate", '<190>devid="SECRET" logid="1501054802" qname=SECRET', "dns"),
            (
                "Cisco",
                "<166>%ASA-6-302013: Built inbound TCP connection SECRET",
                "connection",
            ),
        ]:
            r = firewall(vendor, line, now())
            self.assertNotIn("SECRET", json.dumps(r))
            self.assertEqual(Observation(**r).kind, kind)
            with self.assertRaises(ValueError):
                firewall(vendor, "garbage", now())

    def test_detector(self):
        # test_detector(): detector quality — بيقارن نسبة اكتشاف الحالات ويراجع حد الإنذارات الغلط
        t, val = tune()
        self.assertLessEqual(val[t]["combined"]["fpr"], 0.05)
        for split in ["test", "drift"]:
            new = evaluate(predictions(split), t)
            old = evaluate(predictions(split, forest_scores), 0.65)
            self.assertGreater(new["model"]["recall"], old["model"]["recall"])
            self.assertGreaterEqual(
                new["combined"]["accuracy"], old["combined"]["accuracy"]
            )
            self.assertLessEqual(new["combined"]["fpr"], 0.05)
