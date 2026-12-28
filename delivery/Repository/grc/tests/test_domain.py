import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import domain as d


class Bia(unittest.TestCase):
    def test_equality_passes_and_one_unit_fails(self):
        # test_equality_passes_and_one_unit_fails(): time boundary — بيتأكد إن المساواة مقبولة والزيادة بوحدة بتترفض
        self.assertTrue(d.validate_bia(120, 90, 30, 10, 30)["timeline_ok"])
        self.assertFalse(d.validate_bia(120, 91, 30, 10, 30)["timeline_ok"])

    def test_rpo_is_independent(self):
        # test_rpo_is_independent(): RPO independence — بيراجع حد فقد البيانات بشكل مستقل
        ok = d.validate_bia(120, 10, 10, 31, 30)
        self.assertTrue(ok["timeline_ok"] and not ok["rpo_ok"])
        self.assertFalse(d.validate_bia(120, 200, 10, 0, 30)["timeline_ok"])
        self.assertTrue(d.validate_bia(120, 200, 10, 0, 30)["rpo_ok"])

    def test_invalid_inputs_and_units(self):
        # test_invalid_inputs_and_units(): input validation — بيرفض القيم ووحدات الوقت الغلط
        for bad in (-1, True, "5", None):
            with self.assertRaises(ValueError):
                d.validate_bia(120, bad, 0, 0, 0)
        self.assertEqual(d.to_minutes(2, "hours"), 120)
        self.assertEqual(d.to_minutes(1, "days"), 1440)
        with self.assertRaises(ValueError):
            d.to_minutes(1, "weeks")
        with self.assertRaises(ValueError):
            d.to_minutes(-1)

    def test_recovery_options_pick_cheapest_passing(self):
        # test_recovery_options_pick_cheapest_passing(): recovery cost — بيتأكد من اختيار أرخص بديل مستوفي الشروط
        strategies = [dict(id="cold", rto=2880, rpo=1440, cost=1), dict(id="warm", rto=240, rpo=60, cost=2),
                      dict(id="hot", rto=15, rpo=5, cost=5), dict(id="mirror", rto=1, rpo=0, cost=9)]
        rows, pick = d.recovery_options(120, 30, strategies)
        self.assertEqual(pick, "hot")
        self.assertEqual([r["meets"] for r in rows], [False, False, True, True])
        self.assertEqual(d.recovery_options(10, 0, strategies[:2])[1], None)


class Scoring(unittest.TestCase):
    def test_known_values_and_reproducibility(self):
        # test_known_values_and_reproducibility(): repeatable scores — بيراجع القيم المرجعية وثبات الحساب
        a = d.assess(1, 4, 0.5)
        self.assertEqual((a["inherent"], a["residual"]), (20, 10.0))
        self.assertEqual(a["methodology_id"], d.METHOD_ID)
        self.assertEqual(a, d.assess(1, 4, 0.5))
        self.assertEqual(a["inputs"], dict(tier=1, impact=5, likelihood=4, effectiveness=0.5))

    def test_boundaries_rejected(self):
        # test_boundaries_rejected(): score boundaries — بيرفض مدخلات التقييم برّه الحدود
        for args in ((0, 3), (6, 3), (3, 0), (3, 6), (True, 3), (2.5, 3)):
            with self.assertRaises(ValueError):
                d.inherent(*args)
        for e in (-0.01, 1.01, True, "0.5"):
            with self.assertRaises(ValueError):
                d.residual(10, e)
        with self.assertRaises(ValueError):
            d.impact_for(9)

    def test_effectiveness_is_capped(self):
        # test_effectiveness_is_capped(): effectiveness cap — بيراجع سقف الفاعلية وحدود درجات الخطر
        self.assertEqual(d.residual(20, 1), 2.0)
        self.assertEqual((d.band(4), d.band(5), d.band(16), d.band(17), d.band(25)), ("Low", "Medium", "High", "Critical", "Critical"))

    def test_update_policy(self):
        # test_update_policy(): risk updates — بيراجع تأثير الأدلة المؤكدة والاحتواء على التقييم
        verified = dict(finding_id="f" * 36, exploit_status="verified", chain_steps=[1])
        chain = dict(verified, chain_steps=[1, 2])
        claim = dict(verified, exploit_status="claimed")
        self.assertEqual(d.policy_inputs(0.5, [], [])[:2], (2, 0.5))
        self.assertEqual(d.policy_inputs(0.5, [verified], [])[0], 4)
        self.assertEqual(d.policy_inputs(0.5, [chain], [])[0], 5)
        self.assertEqual(d.policy_inputs(0.5, [claim], []), (2, 0.5, []))
        inc = dict(incident_id="i" * 36, revision=1, contained_at="2026-12-01T10:00:40Z")
        likelihood, eff, causes = d.policy_inputs(0.5, [], [inc])
        self.assertEqual((likelihood, eff, len(causes)), (4, 0.65, 1))
        self.assertEqual(d.policy_inputs(0.85, [], [inc])[1], 0.9)
        self.assertEqual(d.policy_inputs(0.5, [], [dict(inc, contained_at=None)])[1], 0.5)
        many = [dict(inc, incident_id=str(n) * 36) for n in range(5)]
        self.assertEqual(d.policy_inputs(0.5, [], many)[1], 0.65)  # repeated incidents never raise effectiveness further


R = lambda: [dict(id="r1", role="linux", tier=1, likelihood=4, effectiveness=0.0)]
S = lambda: [dict(id="A", cost=10, effectiveness=0.5, roles="*"), dict(id="B", cost=10, effectiveness=0.5, roles="*"),
             dict(id="C", cost=15, effectiveness=0.8, roles="*")]


class Optimizer(unittest.TestCase):
    def test_known_optimum_and_budget(self):
        # test_known_optimum_and_budget(): optimal choice — بيراجع أفضل خفض للخطر في حدود الميزانية
        self.assertEqual(d.optimize(R(), S(), 20)["chosen"], ["C"])
        self.assertEqual(d.optimize(R(), S(), 25)["chosen"], ["A", "C"])
        r = d.optimize(R(), S(), 25)
        self.assertEqual((r["cost"], r["residual_before"], r["residual_after"], r["reduction"]), (25, 20.0, 2.0, 18.0))

    def test_budget_boundary(self):
        # test_budget_boundary(): budget limit — بيتأكد إن التكلفة ما بتعديش المتاح
        self.assertEqual(d.optimize(R(), S(), 15)["chosen"], ["C"])
        self.assertEqual(d.optimize(R(), S(), 14)["chosen"], ["A"])
        self.assertEqual(d.optimize(R(), S(), 9)["chosen"], [])
        for budget in range(0, 40):
            self.assertLessEqual(d.optimize(R(), S(), budget)["cost"], budget)

    def test_mutual_exclusion_and_dependency(self):
        # test_mutual_exclusion_and_dependency(): selection rules — بيراجع التعارض والاعتماد بين البدائل
        ex = S()
        ex[0]["excludes"] = ["C"]
        self.assertEqual(d.optimize(R(), ex, 25)["chosen"], ["B", "C"])
        dep = S() + [dict(id="D", cost=5, effectiveness=0.9, roles="*", requires=["A"])]
        self.assertEqual(d.optimize(R(), dep, 15)["chosen"], ["A", "D"])
        only_d = [dep[3]]
        self.assertEqual(d.optimize(R(), only_d, 100)["chosen"], [])

    def test_roles_and_guards(self):
        # test_roles_and_guards(): review roles — بيراجع صلاحيات المراجعة وشروط الانتقال
        scoped = [dict(id="W", cost=1, effectiveness=0.9, roles=["web"])]
        self.assertEqual(d.optimize(R(), scoped, 10)["reduction"], 0)
        with self.assertRaises(ValueError):
            d.optimize(R(), S(), -1)
        with self.assertRaises(ValueError):
            d.optimize(R(), [dict(id=str(i), cost=1, effectiveness=.1, roles="*") for i in range(17)], 5)


class Aar(unittest.TestCase):
    def test_draft_contains_facts_only(self):
        # test_draft_contains_facts_only(): draft facts — بيتأكد إن المسودة بتعرض الوقائع وتسيب الاعتماد للمسؤول
        inc = dict(incident_id="i1", revision=2, target_asset="a", mitre_technique_id="T1053", exercise_run_id="e",
                   started_at="s", detected_at="d", contained_at=None, recovered_at=None, mttd_sec=10, mttc_sec=None,
                   mttr_sec=None, containment_action="isolate", residual_status="open", finding_id="f")
        out = d.aar_draft(inc)
        self.assertTrue(out["status"].startswith("DRAFT"))
        self.assertEqual(out["metrics"]["mttd_sec"], 10)
        self.assertFalse(out["finding_verified"])
        self.assertIn("Owner sign-off", out["open_items"])


if __name__ == "__main__":
    unittest.main()
