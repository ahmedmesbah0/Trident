import copy
import json
import os
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

import httpx
from fastapi.testclient import TestClient
from jsonschema import ValidationError, validate

from blue import web
from blue.baseline import dataset, scenario, scores
from blue.brief import explain
from blue.drivers import execute, reconcile
from blue.evaluation import evaluate, metrics, predictions, tune
from blue.events import features, ingest
from blue.findings import receive
from blue.incidents import accept, flush, links, mitigation, timing
from blue.lab import assets, sample
from blue.linux import linux
from blue.perimeter import perimeter
from blue.pipeline import demo, detect
from blue.policy import decide, sign
from blue.profiles import contract, fresh, lookup
from blue.rules import match
from blue.store import Store, now
from blue.windows import windows


class Lab(TestCase):
    def setUp(self):
        # setUp(): isolated store — بيجهز قاعدة مؤقتة ونسخة من بيانات الاختبار
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Store(str(Path(tmp.name) / "run.db"))
        self.d = self.enterContext(self.db.transaction())
        self.s = copy.deepcopy(sample)
        self.i = self.s["incident"]
        self.f = self.s["finding"]
        self.ev = self.s["events"]

    def record(self, **actual):
        # record(): save evidence — بيحفظ النتيجة لو مسار الأدلة متحدد
        if root := os.getenv("EVIDENCE"):
            path = (
                Path(root) / ("T-" + self._testMethodName[5:9]) / os.environ["RUN_ID"]
            )
            path.mkdir(parents=True, exist_ok=True)
            (path / "result.json").write_text(
                json.dumps(
                    dict(
                        mode="fixture",
                        utc=now(),
                        commit=os.environ["REV"],
                        reviewer=None,
                        test=self._testMethodName,
                        case=self._testMethodDoc,
                        actual=actual,
                        status="pass",
                    ),
                    indent=2,
                )
            )

    def test_0001_registry(self):
        """Seed lab inventory. Expect reserved addresses and tiers 1 through 4."""
        # test_0001_registry(): lab registry — بيراجع العناوين المحجوزة ومستويات الأصول الأربعة
        self.assertEqual({1, 2, 3, 4}, {a["criticality_tier"] for a in assets.values()})
        self.assertTrue(
            all(p["ip_or_url"].startswith("192.0.2.") for p in assets.values())
        )
        self.record(assets=assets)

    def test_0002_schema(self):
        """Check good examples and expect missing fields to fail."""
        # test_0002_schema(): schema checks — بيقبل الأمثلة السليمة ويرفض الحقول الناقصة
        for k in ["profile", "incident", "finding"]:
            validate(sample[k], contract(k))
            with self.assertRaises(ValidationError):
                validate(contract(k + ".invalid"), contract(k))
        self.record(accepted=3, rejected=3)

    def test_0003_roles(self):
        """Expect analyst denied admin and approval, approver permitted once and audit persists."""
        # test_0003_roles(): role boundaries — بيتأكد إن الموافقة حسب الصلاحية وبتتسجل مرة واحدة
        old = web.db
        self.addCleanup(setattr, web, "db", old)
        web.db = Store(self.db.url + "web")
        with TestClient(web.app) as c:

            def auth(n):
                # auth(): test credentials — بيجهز بيانات الدخول للدور المطلوب
                return n, web.password(n)

            a = auth("analyst")
            self.assertEqual(c.get("/admin", auth=a).status_code, 403)
            with web.db.transaction():
                key = next(
                    a["id"] for a in web.db.all("alerts") if a["rule"] == "LIN-01"
                )
            url = "/decision/" + key + "/approve"
            data = dict(csrf=web.password("csrfapprover"))
            self.assertEqual(c.post(url, auth=a, data=data).status_code, 403)
            self.assertEqual(
                c.post(url, auth=auth("approver"), data=data).status_code, 200
            )
            self.assertEqual(
                c.post(url, auth=auth("approver"), data=data).status_code, 409
            )
        with Store(web.db.url).transaction() as d:
            self.assertEqual(len(d.all("actions")), 1)
            self.assertEqual(len(d.all("outbox")), 2)
            self.record(audit=d.all("audit"), outbox=d.all("outbox"))

    def test_0004_profiles(self):
        """Expect valid profiles under 500 ms locally and stale or unavailable inputs blocked."""
        # test_0004_profiles(): profile freshness — بيراجع زمن الرد ورفض البيانات القديمة أو الغايبة
        traces = [lookup(k) for k in assets]
        self.assertTrue(all(fresh(t) and t["ms"] < 500 for t in traces))
        key = next(iter(assets))
        for code in [404, 200, 0]:

            def mock(req):
                # mock(): profile stub — بيحاكي رد خدمة الأصول
                if not code:
                    raise httpx.ReadTimeout("offline")
                return httpx.Response(code, json=dict(assets[key], criticality_tier=5))

            with httpx.Client(
                transport=httpx.MockTransport(mock), base_url="http://fixture"
            ) as c:
                t = lookup(key, c)
                self.assertFalse(fresh(t))
                traces.append(t)
        self.assertFalse(fresh(traces[0], 0))
        self.record(traces=traces)

    def test_0005_feeds(self):
        """Replay two exports and broken line. Expect UTC conversion and one quarantine."""
        # test_0005_feeds(): feed replay — بيراجع توحيد التوقيت وعزل السطر التالف
        for v in ["Cisco", "FortiGate"]:
            self.assertEqual(
                ingest(
                    self.d,
                    f"vendor={v} device={v}1 asset=web time=2026-01-01T02:00:00+02:00",
                    perimeter,
                ),
                201,
            )
        self.assertEqual(ingest(self.d, "broken", perimeter), 422)
        self.assertEqual(len(self.d.all("quarantine")), 1)
        self.assertTrue(
            all(e["timestamp_utc"].endswith("00:00:00Z") for e in self.d.all("events"))
        )
        self.record(events=self.d.all("events"), quarantine=self.d.all("quarantine"))

    def test_0006_windows(self):
        """Map five IDs, preserving null users and dropping unrelated fields."""
        # test_0006_windows(): Windows fields — بيراجع تحويل الأحداث الخمسة واستبعاد الحقول الزيادة
        for code in (4624, 4625, 1, 13, 19):
            e = windows(
                dict(
                    channel="Security" if code > 20 else "Sysmon",
                    code=code,
                    time=now(),
                    host="client",
                    extra=1,
                )
            )
            self.assertIsNone(e["user"])
            self.assertNotIn("extra", e)
            self.assertEqual(ingest(self.d, e), 201)
        self.record(events=self.d.all("events"))

    def test_0007_linux(self):
        """Join audit fragments then replay a rotated batch. Expect one stored event."""
        # test_0007_linux(): Linux audit — بيتأكد إن تجميع الأجزاء وإعادة القراءة ما يكرروش الحدث
        d = dict(self.ev[0], source="audit", record_id="1")
        (e,) = linux([d, dict(d, parent="systemd")])
        self.assertEqual([ingest(self.d, e) for _ in range(2)], [201, 200])
        self.assertEqual(len(self.d.all("events")), 1)
        self.record(events=self.d.all("events"))

    def test_0008_tags(self):
        """Alter run tags and expect identical numeric prediction inputs and scores."""
        # test_0008_tags(): tag isolation — بيتأكد إن تغيير الوسوم ما يغيّرش التوقعات
        xs = []
        for run in ["a", "b"]:
            for e in self.ev:
                ingest(self.d, dict(e, tags={"X-Exercise-Run-ID": run}))
            xs.append(features(self.d.all("events")))
        self.assertEqual(xs[0], xs[1])
        self.assertEqual(len(set(scores(xs))), 1)
        self.assertEqual(self.d.all("tags")[0]["X-Exercise-Run-ID"], "b")
        self.assertEqual(ingest(self.d, dict(self.ev[0], timestamp_utc="invalid")), 422)
        self.record(x=xs, scores=scores(xs))

    def test_0009_peer(self):
        """Accept matching JSON and SARIF once, reject absent proof and wrong run."""
        # test_0009_peer(): peer evidence — بيرفض الدليل الناقص أو التابع لتشغيل تاني ويمنع التكرار
        sarif = dict(
            version="2.1.0",
            runs=[
                dict(
                    tool=dict(driver=dict(name="fixture")),
                    results=[dict(message=dict(text="assessment"), properties=self.f)],
                )
            ],
        )
        codes = [
            receive(self.d, x)
            for x in [
                self.f,
                sarif,
                dict(self.f, verified_poc=""),
                dict(self.f, exercise_run_id="other"),
                dict(sarif, version="1"),
                {},
            ]
        ]
        self.assertEqual(codes, [201, 200, 422, 422, 422, 422])
        self.record(codes=codes, finding=self.f)

    def test_0010_rules(self):
        """Three complete sequences match. Expired, wrong host, benign and reversed fail."""
        # test_0010_rules(): sequence matching — بيراجع ترتيب الأحداث وتوقيتها وإنها لنفس الجهاز
        results = {}
        for p in ["windows", "network", "linux"]:
            seq = scenario(p)
            self.assertTrue(match(seq))
            results[p] = match(seq)
            self.assertFalse(match(seq[::-1]))
            self.assertFalse(match(scenario(p, False)))
            for change in [
                dict(host_id="other"),
                dict(timestamp_utc="2026-12-01T10:02:00Z"),
            ]:
                self.assertFalse(match(seq[:-1] + [dict(seq[-1], **change)]))
        demo(self.d)
        demo(self.d)
        self.assertEqual(len(self.d.all("alerts")), 3)
        self.record(results=results, alerts=self.d.all("alerts"))

    def test_0011_training(self):
        """Train, validation and test runs must be disjoint with balanced labels."""
        # test_0011_training(): training splits — بيتأكد إن المجموعات متوازنة ومفيش تشغيل مشترك بينها
        seen = set()
        for split in ["train", "validation", "test"]:
            rows, truth = dataset(split)
            self.assertFalse(seen.intersection(truth))
            seen.update(truth)
            self.assertEqual(sum(truth.values()), len(rows) / 2)
            self.assertTrue(all(len(r["x"]) == 4 for r in rows))
            if split == "train":
                self.record(rows=rows, labels=truth, seed=411)

    def test_0012_citations(self):
        """Missing citations or unavailable generator must yield safe template."""
        # test_0012_citations(): citation fallback — بيتأكد إن القالب الآمن بيظهر لو المصدر أو المولّد غايب

        class Missing:
            def post(self, *args, **kwargs):
                # post(): mock generator — بيحاكي رد المولّد
                raise httpx.ConnectError("offline")

        args = ["T1053", self.s["profile"], self.ev, features(self.ev)]
        good = explain(*args)
        fallback = explain(*args, Missing())
        self.assertTrue(good["supported"])
        self.assertFalse(fallback["supported"])
        self.record(template=good, fallback=fallback)

    def test_0013_metrics(self):
        """Reproduce the 3/4/1/2 reference matrix. Freeze before test scoring."""
        # test_0013_metrics(): reference metrics — بيراجع مصفوفة النتائج وتثبيت النموذج قبل التقييم
        m = metrics([1] * 5 + [0] * 5, [1] * 3 + [0] * 6 + [1])
        self.assertEqual(
            [m[k] for k in ["precision", "recall", "f1", "accuracy", "fpr"]],
            [0.75, 0.6, 0.666667, 0.7, 0.2],
        )
        t, s = tune()
        data = predictions("test")
        self.assertLessEqual(s[t]["combined"]["fpr"], 0.05)
        self.record(threshold=t, validation=s, held_out=evaluate(data, t), data=data)

    def intent(self):
        # intent(): response intent — بيجهز طلب استجابة للاختبار
        demo(self.d)
        return next(a for a in self.d.all("alerts") if a["driver"] == "linux")

    def test_0014_policy(self):
        """Test four tiers around 0.8 with protected DC and one synthetic tier-one endpoint."""
        # test_0014_policy(): tier policy — بيراجع قرارات المستويات الأربعة حوالين حد الثقة وحماية خادم النطاق
        a = self.intent()
        out = []
        self.assertEqual(decide(a)[0], "hold")
        for tier in range(1, 5):
            profile = dict(
                self.s["profile"],
                criticality_tier=tier,
                role="web",
                asset_id="temporary",
            )
            assets["temporary"] = profile
            try:
                for score in [0.79, 0.8, 0.81]:
                    b = dict(
                        a,
                        target="temporary",
                        context=lookup("temporary"),
                        driver="cisco",
                        action="restrict",
                        confidence=score,
                    )
                    state = decide(b, 0.8)[0]
                    out.append([tier, score, state])
                    self.assertEqual(
                        state,
                        "hold" if score < 0.8 else "approval" if tier <= 2 else "auto",
                    )
            finally:
                del assets["temporary"]
        for patch in [
            dict(target="unknown"),
            dict(target=list(assets)[1]),
            dict(visible=False),
            dict(uncertain=True),
            dict(context={}),
        ]:
            self.assertIn(
                execute(self.d, dict(a, **patch), "key", threshold=0.8),
                ["deny", "hold"],
            )
        self.assertEqual(
            execute(self.d, a, "key", sign(a, "approver", "key", -1), 0.8), "approval"
        )
        self.assertFalse(self.d.all("actions"))
        self.record(matrix=out)

    def test_0015_rollback(self):
        """Record two vendor changes, reconcile lost acknowledgement, reject replay, restore."""
        # test_0015_rollback(): rollback — بيتأكد من تسوية التأكيد المفقود ومنع التكرار ورجوع الحالة
        a = self.intent()
        for driver, fault in zip(
            ["cisco", "fortigate", "windows", "ad", "linux"],
            ["timeout", "readback", None, None, None],
        ):
            from blue.policy import actions

            b = dict(
                a, driver=driver, action=actions[driver], id=driver, id_alert=driver
            )
            signature = sign(b, "approver", "key")
            self.assertEqual(
                execute(self.d, b, "key", signature, 0.8, fault, 0),
                "reconcile" if fault else "verified",
            )
            self.assertEqual(execute(self.d, b, "key", signature, 0.8), "replay")
        reconcile(self.d)
        self.assertTrue(all(r["health"] == "healthy" for r in self.d.all("actions")))
        self.record(receipts=self.d.all("audit"))

    def test_0016_delivery(self):
        """Expect 10/30/90 seconds, pending late evidence, retry with exactly one receipt."""
        # test_0016_delivery(): delivery retry — بيراجع مواعيد إعادة المحاولة وإن الاستلام بيتسجل مرة واحدة
        self.assertEqual(list(timing(self.i).values()), [10, 30, 90])
        self.assertEqual(
            accept(self.d, dict(self.i, recovered_at=self.i["started_at"])), 422
        )
        self.assertEqual(accept(self.d, self.i), 201)
        flush(self.d)
        self.assertFalse(self.d.all("receipts"))
        demo(self.d)
        updated = dict(self.i, revision=2)
        accept(self.d, updated)

        def lost(req):
            # lost(): lost receipt — بيحاكي ضياع تأكيد الاستلام
            accept(self.d, updated, True)
            raise httpx.ReadTimeout("lost")

        with httpx.Client(
            transport=httpx.MockTransport(lost), base_url="http://fixture"
        ) as c:
            flush(self.d, c)
        self.assertEqual(self.d.all("outbox")[-1]["state"], "pending")
        flush(self.d, clock=lambda: time.time() + 100)
        self.assertEqual(len(self.d.all("receipts")), 2)
        self.assertEqual(self.d.all("outbox")[-1]["code"], 200)
        self.assertEqual(mitigation(self.f, {}), "unresolved")
        retest = dict(self.f, blocked=True, healthy=True, authorized=True)
        self.assertEqual(mitigation(self.f, retest), "verified")
        self.record(outbox=self.d.all("outbox"), before=self.f, after=retest)

    def test_0017_smoke(self):
        """Cold load with peers offline, verify linked receipt, deduplication and conflict."""
        # test_0017_smoke(): offline startup — بيراجع التشغيل من غير الخدمات التانية وكشف التكرار والتعارض
        demo(self.d)
        self.assertTrue(links(self.d, self.i))
        self.assertEqual(accept(self.d, self.i), 200)
        self.assertEqual(accept(self.d, dict(self.i, residual_status="other")), 409)
        self.assertEqual(len(self.d.all("receipts")), 1)
        self.record(
            tags=self.d.all("tags"),
            receipt=self.d.all("receipts"),
            audit=self.d.all("audit"),
        )

    def test_0018_visibility(self):
        """Partial visibility must hold even if an intact rule matches."""
        # test_0018_visibility(): partial visibility — بيتأكد إن نقص الرؤية بيوقف التنفيذ حتى لو القاعدة انطبقت
        for e in self.ev:
            ingest(self.d, e)
        (a,) = detect(self.d, self.ev, visible=False, threshold=1)
        self.assertEqual(a["state"], "hold")
        self.record(alert=a)
