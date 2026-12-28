import io
import json
import sys
import unittest
import zipfile
from base64 import b64encode
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import knowledge as kb
import resilience as r

ASSETS = json.loads((ROOT / "assets.json").read_text())
WEB = dict(hostname="web", criticality_tier=1, mtd_minutes=240, rpo_minutes=15)


class Methods(unittest.TestCase):
    def test_known_answers(self):
        # test_known_answers(): reference scores — بيقارن نتائج طرق التقييم بالقيم المرجعية
        got = {m: (s["inherent"], s["residual"], s["residual_band"]) for m in r.METHODS for s in [r.score(m, 1, 5, 0.5)]}
        self.assertEqual(got, {"NIST-800-30": (25, 12.5, "High"), "ISO-27005": (8, 7, "High"), "OCTAVE-ALLEGRO": (4, 3, "High"),
                               "CRAMM": (7, 5, "High"), "EBIOS": (16, 8, "High"), "MEHARI": (4, 3, "High")})

    def test_never_rises_with_better_controls_and_stays_on_scale(self):
        # test_never_rises_with_better_controls_and_stays_on_scale(): control strength — بيتأكد إن تحسين الضوابط ما يزوّدش الخطر ولا يخرجه عن المقياس
        for m, spec in r.METHODS.items():
            for tier in (1, 2, 3, 4):
                for likelihood in range(1, 6):
                    row = [r.score(m, tier, likelihood, e / 20) for e in range(21)]
                    values = [s["residual"] for s in row]
                    self.assertEqual(values, sorted(values, reverse=True), (m, tier, likelihood))
                    self.assertTrue(all(0 < v <= s["inherent"] <= spec["max"] for v, s in zip(values, row)))

    def test_never_falls_with_likelihood_or_criticality(self):
        # test_never_falls_with_likelihood_or_criticality(): risk factors — بيتأكد إن زيادة الاحتمال أو الأهمية ما تقللش الخطر
        for m in r.METHODS:
            for e in (0, 0.5):
                for tier in (1, 2, 3, 4):
                    v = [r.score(m, tier, l, e)["residual"] for l in range(1, 6)]
                    self.assertEqual(v, sorted(v))
                for l in range(1, 6):
                    v = [r.score(m, t, l, e)["residual"] for t in (4, 3, 2, 1)]
                    self.assertEqual(v, sorted(v))

    def test_parameters_change_the_band_and_bad_ones_are_refused(self):
        # test_parameters_change_the_band_and_bad_ones_are_refused(): custom bands — بيراجع تأثير حدود التصنيف ورفض القيم الغلط
        self.assertEqual(r.score("NIST-800-30", 1, 5, 0.5, {"bands": [2, 5, 10]})["residual_band"], "Critical")
        for method, bad in (("NIST-800-30", {"bands": [9, 4, 16]}), ("NIST-800-30", {"bands": [4, 9, 25]}), ("NIST-800-30", {"weight": 1}),
                            ("OCTAVE-ALLEGRO", {"ranking": {"reputation": 5, "financial": 5, "productivity": 3, "safety": 2, "fines": 1}}),
                            ("MEHARI", {"matrix": [[4, 3, 2, 1]] * 4}), ("GUESS", {})):
            with self.assertRaises(ValueError):
                r.check_params(method, bad)

    def test_invalid_inputs(self):
        # test_invalid_inputs(): score inputs — بيرفض مدخلات الخطر غير الصالحة
        for args in ((9, 3, 0.5), (1, 0, 0.5), (1, 2.5, 0.5), (1, 3, 1.5)):
            with self.assertRaises(ValueError):
                r.score("CRAMM", *args)


class Threats(unittest.TestCase):
    def test_single_points_of_failure(self):
        # test_single_points_of_failure(): failure points — بيحدد الأصول اللي تعطلها بيأثر على باقي الخدمات
        spof = {s["host"]: s for s in r.single_points(ASSETS, r.graph(ASSETS))}
        self.assertIn("lab-gateway", spof)
        self.assertEqual(spof["lab-gateway"]["dependents"], max(s["dependents"] for s in spof.values()))
        self.assertNotIn("lab-client", spof)

    def test_a_second_instance_removes_the_finding(self):
        # test_a_second_instance_removes_the_finding(): redundancy — بيتأكد إن وجود بديل بيشيل نقطة الفشل
        two = {"a": dict(role="web", hostname="a", mtd_minutes=9, depends_on=["api"]), "b": dict(role="api", hostname="b", mtd_minutes=9),
               "c": dict(role="api", hostname="c", mtd_minutes=9)}
        self.assertEqual(r.single_points(two, r.graph(two)), [])
        del two["c"]
        self.assertEqual([s["asset"] for s in r.single_points(two, r.graph(two))], ["b"])

    def test_cycles_are_reported_and_do_not_hang(self):
        # test_cycles_are_reported_and_do_not_hang(): dependency cycles — بيتأكد إن التحليل بيكشف الدوران من غير ما يعلق
        e = [dict(source=a, target=b) for a, b in (("a", "b"), ("b", "c"), ("c", "a"), ("d", "a"))]
        self.assertEqual(r.cycles(e), ["a", "b", "c"])

    def test_only_verified_findings_count_as_evidence(self):
        # test_only_verified_findings_count_as_evidence(): verified evidence — بيتأكد إن النتائج المؤكدة بس بتتحسب كدليل
        key = next(k for k, a in ASSETS.items() if a["role"] == "web")
        f = dict(finding_id="f1", target_asset=key, stride_category="tampering", exploit_status="verified")
        def basis(x):
            # basis(): evidence IDs — بيرجع معرّفات الأدلة اللي التقييم اعتمد عليها
            return next(t for t in r.threats(ASSETS, [x]) if t["asset"] == key and t["category"] == "Tampering")["evidence"]
        self.assertEqual(basis(f), ["f1"])
        self.assertEqual(basis(dict(f, exploit_status="unverified")), [])


class Sla(unittest.TestCase):
    def test_sample(self):
        # test_sample(): sample SLA — بيكشف الغموض والنواقص والتعارض في الاتفاقية التجريبية
        out = r.audit_sla([(ROOT / "samples/sla-sample.txt").read_text()], WEB)
        found = {(f["kind"], f["term"]) for f in out["flags"]}
        for want in (("Vague", "commercially reasonable"), ("Vague", "as soon as possible"), ("Weak position", "sole remedy"),
                     ("Missing", "Data loss limit (RPO)"), ("Missing", "Breach notification deadline"), ("Conflict with BIA", "RTO")):
            self.assertIn(want, found)

    def test_good_sla_is_quiet(self):
        # test_good_sla_is_quiet(): valid SLA — بيتأكد إن الاتفاقية السليمة ما تطلعش تنبيهات
        good = ("Availability is 99.95% each calendar month. A service credit of 10% applies. The recovery time objective is 60 minutes. "
                "The recovery point objective is 15 minutes. The Provider shall notify the Customer of a security breach within 24 hours. "
                "The Customer has a right to audit once a year. On termination the Provider shall return all data within 30 days.")
        self.assertEqual(r.audit_sla([good], WEB)["flags"], [])

    def test_availability_alone_can_break_the_mtd(self):
        # test_availability_alone_can_break_the_mtd(): downtime limit — بيراجع تجاوز مدة التوقف من نسبة الإتاحة لوحدها
        out = r.audit_sla(["Availability is 99% each month."], WEB)
        self.assertTrue(any(f["kind"] == "Conflict with BIA" and "432" in f["reason"] for f in out["flags"]))

    def test_empty(self):
        # test_empty(): empty SLA — بيرفض الاتفاقية الفاضية
        with self.assertRaises(ValueError):
            r.audit_sla(["  "])

    def test_site_follows_budget(self):
        # test_site_follows_budget(): site budget — بيراجع اختيار الموقع وتوضيح عجز الميزانية
        options = [dict(id="warm", name="Warm", rto=200, rpo=10, cost=20), dict(id="hot", name="Hot", rto=15, rpo=5, cost=50), dict(id="cold", name="Cold", rto=900, rpo=900, cost=1)]
        self.assertEqual(r.recommend_site(WEB, options, 50)["pick"], "warm")
        short = r.recommend_site(WEB, options, 15)
        self.assertIsNone(short["pick"])
        self.assertIn("5 short", short["reason"])
        self.assertIn("No option", r.recommend_site(WEB, options[2:], 99)["reason"])


class Breach(unittest.TestCase):
    AWARE = "2026-12-20T10:00:00+00:00"

    def clock(self, now, sent=None, regimes=("GDPR", "PDPL")):
        # clock(): notice clock — بيحسب مواعيد الإخطار حسب الوقت واللوائح
        return {c["id"]: c for c in r.breach_clock(self.AWARE, regimes, sent or {}, now)}

    def test_72_hours_boundary(self):
        # test_72_hours_boundary(): 72 hour limit — بيراجع حالة الإخطار عند نهاية المهلة بالظبط
        self.assertEqual(self.clock("2026-12-23T10:00:00Z")["GDPR-33"]["seconds_left"], 0)
        self.assertEqual(self.clock("2026-12-23T10:00:00Z")["GDPR-33"]["state"], "Urgent")
        self.assertEqual(self.clock("2026-12-23T10:00:01Z")["GDPR-33"]["state"], "Overdue")
        self.assertEqual(self.clock("2026-12-20T12:00:00Z")["GDPR-33"]["state"], "Running")

    def test_late_notice_is_recorded_as_late(self):
        # test_late_notice_is_recorded_as_late(): late notice — بيتأكد إن الإخطار المتأخر بيتسجل كتأخير
        self.assertEqual(self.clock("2026-12-30T00:00:00Z", {"GDPR-33": "2026-12-23T11:00:00Z"})["GDPR-33"]["state"], "Sent late")

    def test_subject_notice_waits_then_skips_the_weekend(self):
        # test_subject_notice_waits_then_skips_the_weekend(): weekend handling — بيراجع فترة الانتظار وتخطّي إجازة آخر الأسبوع
        self.assertIsNone(self.clock("2026-12-21T00:00:00Z")["PDPL-SUBJECT"]["due"])
        # Thursday plus three working days: Sunday, Monday, Tuesday
        self.assertEqual(self.clock("2026-12-25T00:00:00Z", {"PDPL-CENTER": "2026-12-24T09:00:00Z"})["PDPL-SUBJECT"]["due"], "2026-12-29T09:00:00+00:00")

    def test_regime_filter_zone_and_labels(self):
        # test_regime_filter_zone_and_labels(): regime selection — بيراجع اختيار اللوائح وحالة المراجع واشتراط المنطقة الزمنية
        self.assertEqual(set(self.clock("2026-12-21T00:00:00Z", regimes=("GDPR",))), {"GDPR-33"})
        self.assertIn("not yet verified", self.clock("2026-12-21T00:00:00Z")["PDPL-CENTER"]["citation_status"])
        with self.assertRaises(ValueError):
            r.parse_utc("2026-12-21T00:00:00")

    def test_escalation(self):
        # test_escalation(): escalation levels — بيراجع مستوى التصعيد حسب الأهمية وحالة المهلة
        self.assertEqual([r.escalation(3, []), r.escalation(3, [dict(state="Running")]), r.escalation(3, [dict(state="Overdue")]), r.escalation(1, [])], [1, 2, 3, 3])


class Aar(unittest.TestCase):
    INC = dict(mttd_sec=300, mttc_sec=901, mttr_sec=None, mitre_technique_id="T1110.003", contained_at="x")

    def test_boundary_missed_and_unresolved(self):
        # test_boundary_missed_and_unresolved(): review deadlines — بيفرّق بين الالتزام بالمهلة وتجاوزها والحالة المعلّقة
        out = r.score_aar(self.INC, 1)
        self.assertEqual([l["state"] for l in out["levels"]], ["Met", "Missed", "Unresolved"])
        self.assertEqual([a["control"] for a in out["recommendations"]], ["C-IR", "C-MFA"])

    def test_recommended_controls_exist(self):
        # test_recommended_controls_exist(): control IDs — بيتأكد إن كل الضوابط المقترحة موجودة في الدليل
        known = {c["id"] for c in kb.CONTROLS}
        self.assertLessEqual(set(r.CONTROL_FOR.values()) | {v[0] for v in r.LATE.values()} | {"C-PEN"}, known)

    def test_open_incident_is_called_out(self):
        # test_open_incident_is_called_out(): open incident — بيتأكد إن التوصيات بتوضح إن الحادثة لسه ما اتحتوتش
        self.assertTrue(any("No containment" in a["text"] for a in r.score_aar(dict(self.INC, contained_at=None, mttc_sec=None), 4)["recommendations"]))


class Docx(unittest.TestCase):
    @staticmethod
    def make(lines, prefix=""):
        # make(): DOCX fixture — بيجهز مستند تجريبي من السطور
        w = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
        body = "".join(f"<w:p><w:r><w:t>{x}</w:t></w:r></w:p>" for x in lines)
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as z:
            z.writestr("word/document.xml", f'{prefix}<w:document {w}><w:body>{body}</w:body></w:document>')
        return b64encode(out.getvalue()).decode()

    def test_reads_clauses(self):
        # test_reads_clauses(): clause extraction — بيراجع قراءة البنود من المستند
        text = [x for x in (ROOT / "samples/regulation-sample.txt").read_text().splitlines() if x]
        clauses = kb.split_clauses(kb.read_document("x.docx", self.make(text)))
        self.assertEqual(len(clauses), 7)
        self.assertEqual(clauses[3]["params"], {"breach_notify_hours": ("<=", 24)} if isinstance(clauses[3]["params"].get("breach_notify_hours"), tuple) else {"breach_notify_hours": ["<=", 24]})

    def test_refuses_entities_and_other_zips(self):
        # test_refuses_entities_and_other_zips(): unsafe documents — بيرفض الكيانات والأرشيفات اللي مش مستندات
        with self.assertRaises(ValueError):
            kb.read_document("x.docx", self.make(["a"], '<!DOCTYPE x [<!ENTITY a "b">]>'))
        with self.assertRaises(ValueError):
            kb.read_document("x.docx", b64encode(b"PK\x03\x04junk").decode())


if __name__ == "__main__":
    unittest.main()
