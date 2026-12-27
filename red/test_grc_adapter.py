"""Offline check: the adapter's output satisfies the GRC findings contract.

Validates against grc/contracts/finding.json and replays GRC's extra server-side
rules (grc/app.py validate()): the target_asset must be known, chain_steps order
must be sorted and unique, and verified_poc must be non-empty. No network.
"""

import json
import sys
import unittest
from pathlib import Path

import grc_adapter

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "grc" / "contracts" / "finding.json").read_text(encoding="utf-8"))
ASSETS = set(json.loads((ROOT / "grc" / "assets.json").read_text(encoding="utf-8")))
SAMPLE = ROOT / "evidence" / "red-sample" / "report.json"
WEB = grc_adapter.DEFAULT_WEB_ASSET


def grc_validate(finding):
    """Replicate grc/app.py validate('finding', payload)."""
    # grc_validate(): contract validation — بيراجع النتيجة حسب عقد الحوكمة
    from jsonschema import Draft202012Validator
    assert Draft202012Validator(SCHEMA).is_valid(finding), "schema invalid"
    assert finding["target_asset"] in ASSETS, "unknown asset"
    order = [s["order"] for s in finding["chain_steps"]]
    assert order == sorted(set(order)), "chain order not sorted/unique"
    assert finding["verified_poc"].strip(), "empty verified_poc"


class Adapter(unittest.TestCase):
    def setUp(self):
        # setUp(): report fixture — بيجهز نتائج التقرير للاختبار
        report = json.loads(SAMPLE.read_text(encoding="utf-8"))
        self.findings = grc_adapter.build(report, WEB)

    def test_default_asset_is_a_known_grc_asset(self):
        # test_default_asset_is_a_known_grc_asset(): default asset — بيتأكد إن الأصل الافتراضي موجود في السجل
        self.assertIn(WEB, ASSETS)

    def test_at_least_one_finding(self):
        # test_at_least_one_finding(): finding count — بيتأكد إن فيه نتيجة واحدة على الأقل
        self.assertTrue(self.findings)

    def test_every_finding_passes_the_grc_contract(self):
        # test_every_finding_passes_the_grc_contract(): finding schema — بيتأكد إن كل نتيجة مطابقة للعقد
        for f in self.findings:
            grc_validate(f)

    def test_classification_is_filled(self):
        # test_classification_is_filled(): classification — بيتأكد إن بيانات التصنيف متسجلة
        for f in self.findings:
            self.assertTrue(f["cwe_id"] and f["mitre_technique_id"] and f["cvss_vector"])
            self.assertEqual(f["exploit_status"], "verified")

    def test_synthetic_report_shapes_also_pass(self):
        # test_synthetic_report_shapes_also_pass(): synthetic reports — بيراجع توافق أشكال التقارير التجريبية مع العقد
        report = {
            "target": "http://127.0.0.1:4280/",
            "evidence": [
                {"ref": "EV-1", "step_index": 0, "tool": "http_get",
                 "args": {"url": "http://t/login.php"}, "ok": True, "exit_code": 200,
                 "sha256": "a" * 64},
                {"ref": "EV-2", "step_index": 1, "tool": "web_probe",
                 "args": {"action": "sqli"}, "ok": True, "exit_code": 0,
                 "sha256": "b" * 64},
            ],
            "findings": [
                {"id": "F-1", "title": "SQL injection on id", "severity": "high",
                 "evidence_ref": "EV-2", "description": "boolean-based"},
                {"id": "F-2", "title": "Reflected XSS in name", "severity": "medium",
                 "evidence_ref": "EV-2"},
            ],
        }
        built = grc_adapter.build(report, WEB)
        self.assertEqual(len(built), 2)
        for f in built:
            grc_validate(f)
        # the chain for the second finding includes both executed steps
        self.assertEqual([s["order"] for s in built[1]["chain_steps"]], [1, 2])


if __name__ == "__main__":
    unittest.main(verbosity=2)
