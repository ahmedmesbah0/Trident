import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import advisor as ad
import knowledge as kb
import rag


def clause(i, text, fw="X", title="Notice", params=None, direction=None):
    # clause(): sample clause — بيجهز بند تجريبي بالخصائص المطلوبة
    return dict(id=i, fw=fw, title=title, text=text, citation=i + ", page 1", params=params or {}, direction=direction, facets=[])


A = clause("X:4", "The entity shall notify the Authority within 24 hours.", params={"breach_notify_hours": ["<=", 24]})
B = clause("GDPR:Art. 33", "Notify the supervisory authority within 72 hours.", "GDPR", params={"breach_notify_hours": ["<=", 72]})


class Mapping(unittest.TestCase):
    def setUp(self):
        # setUp(): advisor fixture — بيجهز بيانات المستشار للاختبار
        self.request, self.ids = ad.map_request([(A, [B])])

    def check(self, reading=None, **match):
        # check(): check reading — بيراجع التفسير على ضوء البنود المطابقة
        m = dict(candidate="K1", relation="Partially Overlapping", rationale="Both require a notice, but C1 allows 24 hours and K1 allows 72.", candidate_quote="within 72 hours")
        r = dict(clause="C1", obligation="Notify within 24 hours", who="entity", deadline="24 hours", quote="shall notify the Authority", matches=[m | match])
        return ad.map_check(dict(clauses=[r | (reading or {})]), self.request, self.ids)

    def test_good_answer_names_clauses(self):
        # test_good_answer_names_clauses(): clause references — بيتأكد إن الإجابة السليمة بتذكر البنود
        got, dropped = self.check()
        self.assertEqual(dropped, [])
        self.assertIn("X:4 allows 24 hours and GDPR:Art. 33", got[0][2][0]["rationale"])

    def test_invented_quote_number_or_id_is_dropped(self):
        # test_invented_quote_number_or_id_is_dropped(): unsupported claims — بيرفض الاقتباسات والأرقام والمعرّفات اللي ملهاش سند
        self.assertEqual(self.check(dict(quote="must inform every customer"))[0], [])
        self.assertEqual(self.check(dict(obligation="Notify within 48 hours"))[0], [])
        self.assertEqual(self.check(dict(clause="C9"))[0], [])
        for bad in (dict(candidate="K7"), dict(candidate_quote="within 12 hours only"), dict(rationale="Both require a notice inside a window of 36 hours")):
            self.assertEqual(self.check(**bad)[0][0][2], [], bad)

    def test_code_overrules_equivalent_when_limits_differ(self):
        # test_code_overrules_equivalent_when_limits_differ(): limit comparison — بيتأكد إن اختلاف الحدود بيلغي حكم التكافؤ
        got = self.check(relation="Equivalent")[0][0][2][0]
        self.assertEqual(got["relation"], "Partially Overlapping")
        self.assertIn("lowered", got["note"])

    def test_unconfirmed_ai_mapping_gives_no_coverage(self):
        # test_unconfirmed_ai_mapping_gives_no_coverage(): pending mapping — بيتأكد إن الربط غير المؤكد ما يتحسبش ضمن التغطية
        m = dict(a="X:4", b="GDPR:Art. 33", relation="Overlapping", status="proposed", origin=kb.AI_ORIGIN)
        self.assertEqual(kb.related("X:4", [m]), set())
        self.assertEqual(kb.related("X:4", [m | dict(status="confirmed")]), {"GDPR:Art. 33"})


class Drafts(unittest.TestCase):
    def test_citation_and_number_gate(self):
        # test_citation_and_number_gate(): citation gate — بيراجع صحة المراجع والأرقام
        good = dict(text="Report within 24 hours [C1].", cites=["C1"])
        kept, dropped = ad.cited([good, dict(text="Report soon", cites=[]), dict(text="Report", cites=["C8"]), dict(text="Report in 99 hours", cites=["C1"])], {"C1": A["text"]})
        self.assertEqual(([e["text"] for e in kept], dropped), (["Report within 24 hours."], 3))

    def test_policy_needs_all_three_tiers(self):
        # test_policy_needs_all_three_tiers(): policy tiers — بيتأكد إن السياسة لازم تشمل المستويات التلاتة
        control = dict(id="C-IR", name="Response", owner="Lead", implements=["X:4"])
        request, ids = ad.policy_request(control, [A, B])
        e = [dict(text="Notify the Authority.", cites=["C1"])]
        docs, _ = ad.policy_check(dict(executive=e, standard=e, procedure=e), request, ids)
        self.assertEqual([d["clauses"] for d in docs], [["X:4"]] * 3)
        self.assertIsNone(ad.policy_check(dict(executive=e, standard=e, procedure=[]), request, ids)[0])

    def test_threat_paths_must_exist_and_names_stay_home(self):
        # test_threat_paths_must_exist_and_names_stay_home(): threat paths — بيراجع وجود المسارات وإن الأسماء بتفضل محلية
        assets = {k: dict(role=r, criticality_tier=2, hostname="SECRET-" + r, mtd_minutes=60) for k, r in (("a" * 8, "web"), ("b" * 8, "dc"), ("c" * 8, "fortigate"))}
        edges = [dict(source="a" * 8, target="b" * 8, kind="declared")]
        request, ids = ad.threat_request(assets, edges, [], [])
        self.assertNotIn("SECRET", str(request))
        self.assertNotIn("forti", str(request).lower())
        t = dict(asset="A2", category="Spoofing", threat="Stolen service login", via=["A1", "A2"], check="Read the log")
        got, _, dropped = ad.threat_check(dict(threats=[t, t | dict(asset="A3", via=["A1", "A3"])], single_points=[]), request, ids)
        self.assertEqual((len(got), dropped), (1, 1))

    def test_aar_request_has_no_names(self):
        # test_aar_request_has_no_names(): review privacy — بيتأكد إن طلب المراجعة مفيهوش أسماء
        incident = dict(mitre_technique_id="T1110.003", containment_action="block_ip 10.41.20.41 on opnsense, approved by approver", approval_id="x", recovered_at="t",
                        xai=dict(reason="user svc_x failed"))
        text = str(ad.aar_request(incident, 3, [dict(metric="MTTD", value=12, target=60, state="Met")], [dict(id="C-IR", name="Response", owner="Somebody")]))
        for secret in ("10.41", "svc_x", "opnsense", "Somebody", "approver"):
            self.assertNotIn(secret, text)

    def test_no_answer_when_clauses_are_silent(self):
        # test_no_answer_when_clauses_are_silent(): missing evidence — بيتأكد إن مفيش إجابة من غير سند في البنود
        request, ids = ad.ask_request("What about taxes?", [A])
        self.assertEqual(ad.ask_check(dict(reading=[dict(clause="C1", about="notice", helps=False)], answer=[dict(text="Pay.", cites=["C1"])]), request, ids)[0], [])


class Retrieval(unittest.TestCase):
    def test_fusion_prefers_what_both_searches_found(self):
        # test_fusion_prefers_what_both_searches_found(): search fusion — بيتأكد إن النتيجة المشتركة بين البحثين بتاخد أولوية
        self.assertEqual(rag.fuse(["a", "b"], ["b", "c"])[0], "b")
        self.assertEqual(rag.order(["a", "b"], ["b", "c"], True), ["b", "c", "a"])


if __name__ == "__main__":
    unittest.main()
