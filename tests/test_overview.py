import json
from pathlib import Path
import json
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from fastapi.testclient import TestClient

from blue import web
from blue.store import Store


class Dashboard(TestCase):
    def setUp(self):
        # setUp(): temp dashboard db and client — بيجهّز داتابيز داشبورد مؤقتة وكلاينت
        root = self.enterContext(TemporaryDirectory())
        self.db = Store(str(Path(root) / "dashboard.db"))
        self.enterContext(patch.object(web, "db", self.db))
        self.enterContext(patch.object(web, "LAB", True))
        self.client = self.enterContext(TestClient(web.app))
        self.auth = ("analyst", web.password("analyst"))

    def get(self, **params):
        # get(): fetch a telemetry view and assert no-store — بيجيب فيو من التيليمتري ويتأكد إنه مايتخزّنش
        response = self.client.get("/telemetry", auth=self.auth, params=params)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["cache-control"], "no-store")
        return response.text

    def populate(self):
        # populate(): seed events and feed scores — بيزرع أحداث ودرجات فيد للداشبورد
        with self.db.transaction():
            for i, minute in enumerate([3, 3, 12, 12, 16, 16, 18, 18]):
                t = f"2026-12-18T19:{minute:02d}:0{i}Z"
                self.db.put(
                    "events",
                    str(i),
                    dict(
                        timestamp_utc=t,
                        received_utc=t,
                        source="Linux auth",
                        device="LIN01",
                        kind="event" if i % 2 else "session",
                        code=6,
                        event_id=str(i),
                        raw_log="<script>unsafe()</script>",
                    ),
                )
            self.db.put(
                "feed_scores",
                "Linux auth",
                dict(
                    source="Linux auth",
                    total=6,
                    count=2,
                    score=0,
                    latest=t,
                    model="live-knn-1",
                ),
            )
            self.db.put("feed_contact", "Linux auth", dict(at="2000-01-01T00:00:00Z"))

    def test_access_and_empty_states(self):
        # test_access_and_empty_states(): auth gate and every view renders — بيتأكد من صلاحية الدخول وإن كل فيو بيظهر
        self.assertEqual(self.client.get("/telemetry").status_code, 401)
        self.assertEqual(
            self.client.get(
                "/telemetry", auth=("admin", web.password("admin"))
            ).status_code,
            403,
        )
        for view in [
            "overview",
            "sources",
            "incidents",
            "network",
            "events",
            "reports",
            "mitre",
            "detection",
            "ai",
            "response",
            "settings",
        ]:
            self.assertIn("TRIDENT", self.get(view=view))

    def test_detection_quality_shows_confusion_matrix_and_drift(self):
        # test_detection_quality_shows_confusion_matrix_and_drift(): show matrix and drift numbers — بيتأكد إن الماتريكس وأرقام الـ drift بتظهر
        html = self.get(view="detection")
        for text in ("Synthetic test set", "Sensitivity versus false alarms", "Concept drift", "hybrid-v2", "0.958"):
            self.assertIn(text, html)
        lab = json.loads(Path("evaluation-lab.json").read_text())
        for text in ("Live lab, held-out runs", "Running on the SOC now", "network, slow tunnel", f"{lab['held_out']['combined']['recall']:.3f}"):
            self.assertIn(text, html)
        self.assertNotIn("<td>True</td>", html)

    def test_response_policy_is_explained(self):
        # test_response_policy_is_explained(): response policy text shown — بيتأكد إن شرح سياسة الاستجابة ظاهر
        self.assertIn("Needs human approval", self.get(view="response"))

    def test_archive_vs_scoring_window(self):
        # test_archive_vs_scoring_window(): archive vs scoring window and escaping — بيتأكد من فرق الأرشيف عن نافذة التقييم وإن الـ HTML بيتأمّن
        self.populate()
        html = self.get()
        self.assertIn("8 stored", html)
        self.assertIn("4</b><small>Session starts", html)
        self.assertIn("Linux auth LIN01", html)
        self.assertIn("Quiet", html)
        self.assertIn("8 events · Window", html)
        self.assertNotIn("<script>unsafe()", html)
        self.assertIn("2 events in that UTC minute", self.get(view="sources"))
        self.assertIn("4 matching", self.get(view="events", q="lin01", kind="session"))
        self.assertNotIn("LIN01", self.get(view="network"))
        self.assertNotIn("unsafe", self.get(view="reports"))
