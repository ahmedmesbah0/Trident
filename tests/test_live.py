from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from fastapi.testclient import TestClient

from blue import rehearsal, web
from blue.live import assess, vector
from blue.router import Brief
from blue.store import Store
from collect import record


class LiveTests(TestCase):
    def setUp(self):
        # setUp(): temp signals db and web client — بيجهّز داتابيز إشارات مؤقتة وكلاينت ويب
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(setattr, web, "db", web.db)
        web.db = Store(str(Path(tmp.name) / "signals.db"))
        self.client = self.enterContext(TestClient(web.app))
        self.analyst = ("analyst", web.password("analyst"))
        self.start = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.form = {"csrf": web.password("csrfanalyst"), "revision": 1}

    def rows(self, n, kind="failure", source="Ubuntu auth", code=5):
        # rows(): build N telemetry records — بيبني N سجل تيليمتري للتست
        return [
            record(
                source,
                (self.start + timedelta(seconds=i % 60)).isoformat(),
                i,
                code,
                kind,
            )
            for i in range(n)
        ]

    def post(self, rows):
        # post(): send rows to the telemetry endpoint — بيبعت القراءات وبيتأكد إن الطلب نجح
        response = self.client.post(
            "/api/v1/telemetry",
            json=rows,
            auth=("collector", web.password("collector")),
        )
        self.assertEqual(response.status_code, 200)
        return response.json()

    def case(self):
        # case(): the single live case, no actions yet — بيرجّع الكيس الوحيد من غير أكشنز
        with web.db.transaction() as d:
            (c,) = d.all("live_cases")
            self.assertFalse(d.all("actions"))
            self.assertFalse(d.all("trials"))
            return c

    def test_late_data_and_review(self):
        # test_late_data_and_review(): late events and analyst review — بيتأكد من الأحداث المتأخرة ومراجعة المحلل
        rows = self.rows(6)
        self.assertEqual(self.post(rows[:4])["incidents"], 0)
        self.assertEqual(self.post(rows[4:5])["incidents"], 1)
        self.assertEqual(self.post(rows[:5])["duplicates"], 5)
        case = self.case()
        self.assertEqual(case["revision"], 1)
        url = "/incident/" + case["id"]
        self.assertIn(url, self.client.get("/", auth=self.analyst).text)
        self.assertIn(
            "Local model explanation", self.client.get(url, auth=self.analyst).text
        )
        form = dict(self.form, decision="benign")
        self.assertEqual(
            self.client.post(url + "/review", data=form, auth=self.analyst).status_code,
            200,
        )
        self.assertEqual(
            self.client.post(url + "/review", data=form, auth=self.analyst).status_code,
            409,
        )
        self.assertEqual(self.post(rows)["incidents"], 0)
        self.assertEqual(self.case()["revision"], 3)
        self.assertEqual(self.case()["state"], "open")

    def test_aggregate_consent(self):
        # test_aggregate_consent(): brief needs aggregate consent — بيتأكد إن البريف محتاج موافقة على المجمّع بس
        self.post(self.rows(5))
        url = "/incident/" + self.case()["id"] + "/summary"
        with patch(
            "blue.web.router_note",
            return_value={"suggestion": "Check authentication [E1]", "model": "mock"},
        ) as note:
            self.assertEqual(
                self.client.post(url, auth=self.analyst, data=self.form).status_code,
                422,
            )
            note.assert_not_called()
            result = self.client.post(
                url, auth=self.analyst, data=dict(self.form, consent="counts-technique-tier")
            )
            self.assertIn("Check authentication", result.text)
            note.assert_called_once_with(
                dict(technique="unknown", tier=None, counts=[5, 5, 0, 0]), "/brief"
            )
            Brief(**note.call_args.args[0])

    def test_production_firewall_stays_local(self):
        # test_production_firewall_stays_local(): FortiGate cases stay offline — بيتأكد إن كيسات الفورتي بتفضل محلية من غير ذكاء اصطناعي
        self.post(self.rows(5))
        case = self.case()
        url = "/incident/" + case["id"]
        self.assertIn("Request AI brief", self.client.get(url, auth=self.analyst).text)
        mixed = [dict(case["evidence"][0], source="FortiGate")] + case["evidence"][1:]
        # R-NET-1 labels a FortiGate + OPNsense case with the source of its last event.
        for change in (dict(source="FortiGate"), dict(source="OPNsense", evidence=mixed)):
            with web.db.transaction():
                web.db.put("live_cases", case["id"], dict(case, **change), True)
            self.assertNotIn("Request AI brief", self.client.get(url, auth=self.analyst).text)
            with patch("blue.web.router_note") as note:
                r = self.client.post(url + "/summary", auth=self.analyst, data=dict(self.form, consent="counts-technique-tier"))
                self.assertEqual(r.status_code, 403)
                note.assert_not_called()

    def test_learning(self):
        # test_learning(): a spike triggers, steady does not — بيتأكد إن الطفرة بتولّع والعادي لأ
        normal = self.rows(2, "event", "Windows Firewall")
        baseline = [vector(normal)] * 15
        steady = assess("Windows Firewall", normal, baseline)
        spike = assess(
            "Windows Firewall", self.rows(140, "event", "Windows Firewall"), baseline
        )
        self.assertFalse(steady["trigger"])
        self.assertTrue(spike["trigger"])
        self.assertIn("events", spike["explanation"])

    def test_defender(self):
        # test_defender(): a Defender event opens an incident — بيتأكد إن حدث Defender بيفتح حادثة
        self.assertEqual(
            self.post(self.rows(1, "event", "Windows Defender", 1116))["incidents"], 1
        )
        self.assertEqual(self.case()["source"], "Windows Defender")

    def test_tickets(self):
        # test_tickets(): one-shot approval ticket — بيتأكد إن تذكرة الموافقة بتتصرف مرة واحدة وبتنتهي
        with web.db.transaction() as db:
            token = rehearsal.ticket("secret", "block")

            def check(action="block", actor="approver"):
                # check(): authorize an action with the ticket — بيحاول يصرّح الأكشن بالتذكرة
                return rehearsal.authorize(db, "secret", action, token, actor)

            self.assertFalse(check("isolate"))
            self.assertFalse(check(actor="analyst"))
            self.assertTrue(check())
            self.assertFalse(check())
            with patch("blue.rehearsal.time.time", return_value=1):
                expired = rehearsal.ticket("secret", "block")
            self.assertFalse(
                rehearsal.authorize(db, "secret", "block", expired, "approver")
            )
