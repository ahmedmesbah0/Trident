from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from fastapi.testclient import TestClient

from blue import rehearsal, web
from blue.live import assess, vector
from blue.router import Summary
from blue.store import Store
from collect import record


class LiveTests(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(setattr, web, "db", web.db)
        web.db = Store(str(Path(tmp.name) / "signals.db"))
        self.client = self.enterContext(TestClient(web.app))
        self.analyst = ("analyst", web.password("analyst"))
        self.start = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.form = {"csrf": web.password("csrfanalyst"), "revision": 1}

    def rows(self, n, kind="failure", source="Ubuntu auth", code=5):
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
        response = self.client.post(
            "/api/v1/telemetry",
            json=rows,
            auth=("collector", web.password("collector")),
        )
        self.assertEqual(response.status_code, 200)
        return response.json()

    def case(self):
        with web.db.transaction() as d:
            (c,) = d.all("live_cases")
            self.assertFalse(d.all("actions"))
            self.assertFalse(d.all("trials"))
            return c

    def test_late_data_and_review(self):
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
                url, auth=self.analyst, data=dict(self.form, consent="counts-only")
            )
            self.assertIn("Check authentication", result.text)
            note.assert_called_once_with(
                dict(
                    live_counts=True,
                    count=1,
                    technique="unknown",
                    features=[5, 5, 0, 0],
                )
            )
            Summary(**note.call_args.args[0])

    def test_production_firewall_stays_local(self):
        self.post(self.rows(5))
        case = self.case()
        url = "/incident/" + case["id"]
        self.assertIn("Request AI summary", self.client.get(url, auth=self.analyst).text)
        mixed = [dict(case["evidence"][0], source="FortiGate")] + case["evidence"][1:]
        # R-NET-1 labels a FortiGate + OPNsense case with the source of its last event.
        for change in (dict(source="FortiGate"), dict(source="OPNsense", evidence=mixed)):
            with web.db.transaction():
                web.db.put("live_cases", case["id"], dict(case, **change), True)
            self.assertNotIn("Request AI summary", self.client.get(url, auth=self.analyst).text)
            with patch("blue.web.router_note") as note:
                r = self.client.post(url + "/summary", auth=self.analyst, data=dict(self.form, consent="counts-only"))
                self.assertEqual(r.status_code, 403)
                note.assert_not_called()

    def test_learning(self):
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
        self.assertEqual(
            self.post(self.rows(1, "event", "Windows Defender", 1116))["incidents"], 1
        )
        self.assertEqual(self.case()["source"], "Windows Defender")

    def test_tickets(self):
        with web.db.transaction() as db:
            token = rehearsal.ticket("secret", "block")

            def check(action="block", actor="approver"):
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

    def test_broker_only_exports_counts(self):
        import json

        import httpx

        from blue.router import complete

        def send(request):
            body = json.loads(request.content)
            text = body["messages"][0]["content"]
            self.assertIn("5.0, 5.0, 0.0, 0.0", text)
            for key in (
                "Ubuntu",
                "fingerprint",
                "timestamp",
                "actor",
                "source",
                "T1110",
            ):
                self.assertNotIn(key, text)
            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "content": "Verify whether the five failures were related [E1]."
                            }
                        }
                    ],
                    "usage": {"prompt_tokens": 120, "completion_tokens": 14},
                },
            )

        with httpx.Client(transport=httpx.MockTransport(send)) as client:
            answer = complete(
                Summary(
                    technique="unknown",
                    features=[5, 5, 0, 0],
                    count=1,
                    live_counts=True,
                ),
                client,
                "temporary",
                "openrouter/free",
            )
            self.assertIn("[E1]", answer["suggestion"])
