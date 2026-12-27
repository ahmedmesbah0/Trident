import base64
import sys
import unittest
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import knowledge as k
import sarif


def make_pdf(pages):
    # make_pdf(): sample PDF — بيجهز مستند تجريبي من الصفحات
    objs, kids = [], []
    for i, text in enumerate(pages):
        content = zlib.compress(("BT /F1 12 Tf 50 700 Td " + " ".join(f"({line.replace('(', '[').replace(')', ']')}) Tj 0 -14 Td" for line in text.split("\n")) + " ET").encode())
        n = 10 + i * 2
        objs.append(f"{n} 0 obj\n<< /Type /Page /Contents {n + 1} 0 R >>\nendobj\n".encode())
        objs.append(f"{n + 1} 0 obj\n<< /Filter /FlateDecode /Length {len(content)} >>\nstream\n".encode() + content + b"\nendstream\nendobj\n")
    return b"%PDF-1.4\n" + b"".join(objs) + b"%%EOF"


DOC = "Article 7 Breach notice\nThe controller shall notify the authority of a personal data breach within 48 hours.\nArticle 8 Log retention\nThe controller must retain audit logs for at least 2 years."


class Sarif(unittest.TestCase):
    def doc(self, **over):
        # doc(): SARIF fixture — بيبني تقرير تجريبي مع التعديلات المطلوبة
        props = dict(exercise_run_id="r1", target_asset="a1", mitre_technique_id="T1190", cwe_id="CWE-89", stride_category="Tampering",
                     cvss_vector="CVSS:3.1/AV:N", exploit_status="verified", verified_poc="poc", chain_steps=[{"order": 1, "evidence": "e"}])
        props.update(over)
        return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "red"}}, "results": [{"guid": "f1", "ruleId": "x", "properties": props}]}]}

    def test_converts(self):
        # test_converts(): SARIF conversion — بيراجع تحويل التقرير لنتيجة
        item = sarif.convert(self.doc())[0]
        self.assertEqual((item["finding_id"], item["schema_version"], item["cwe_id"]), ("f1", "1.0", "CWE-89"))

    def test_run_level_properties_are_used(self):
        # test_run_level_properties_are_used(): run properties — بيتأكد من استخدام خصائص التشغيل
        d = self.doc()
        d["runs"][0]["properties"] = {"target_asset": "a9"}
        del d["runs"][0]["results"][0]["properties"]["target_asset"]
        self.assertEqual(sarif.convert(d)[0]["target_asset"], "a9")

    def test_rejects_missing_evidence_and_bad_version(self):
        # test_rejects_missing_evidence_and_bad_version(): invalid reports — بيرفض التقرير لو الدليل ناقص أو الإصدار غلط
        d = self.doc()
        del d["runs"][0]["results"][0]["properties"]["verified_poc"]
        for bad in (d, {"version": "2.0.0", "runs": []}, {"version": "2.1.0", "runs": []}, {"version": "2.1.0", "runs": [{"results": []}]}):
            with self.assertRaises(ValueError):
                sarif.convert(bad)

    def test_detects(self):
        # test_detects(): SARIF detection — بيميّز التقرير عن النتيجة المفردة
        self.assertTrue(sarif.is_sarif({"runs": []}))
        self.assertFalse(sarif.is_sarif({"finding_id": "x"}))


class Parsing(unittest.TestCase):
    def test_pdf_text_and_pages(self):
        # test_pdf_text_and_pages(): PDF extraction — بيراجع استخراج النص وتقسيم الصفحات
        pages = k.pdf_pages(make_pdf([DOC.split("\n")[0] + "\n" + DOC.split("\n")[1], "\n".join(DOC.split("\n")[2:])]))
        self.assertEqual(len(pages), 2)
        self.assertIn("48 hours", pages[0])

    def test_pdf_errors_are_clear(self):
        # test_pdf_errors_are_clear(): PDF errors — بيتأكد إن سبب فشل القراءة واضح
        with self.assertRaises(ValueError):
            k.pdf_pages(b"%PDF-1.4\n1 0 obj\n<< /Type /ObjStm >>\nendobj")
        with self.assertRaises(ValueError):
            k.pdf_pages(b"not a pdf")

    def test_clause_split_citations_and_params(self):
        # test_clause_split_citations_and_params(): clause parsing — بيراجع تقسيم البنود ومراجعها وقيمها
        clauses = k.split_clauses(["Article 7 Breach notice\nThe controller shall notify the authority of a personal data breach within 48 hours.", "Article 8 Log retention\nThe controller must retain audit logs for at least 2 years."])
        self.assertEqual([(c["ref"], c["page"]) for c in clauses], [("Article 7", 1), ("Article 8", 2)])
        self.assertEqual(clauses[0]["params"], {"breach_notify_hours": ["<=", 48]})
        self.assertEqual(clauses[1]["params"], {"log_retention_days": [">=", 730]})
        self.assertTrue(all(c["obligation"] for c in clauses))
        self.assertIn("breach_notification", clauses[0]["facets"])

    def test_read_document_limits(self):
        # test_read_document_limits(): file limits — بيتأكد من تطبيق قيود قراءة المستند
        with self.assertRaises(ValueError):
            k.read_document("x", base64.b64encode(b"\xff\xfe\x00bad").decode())
        self.assertEqual(k.read_document("x.txt", base64.b64encode(b"Article 1 A\nshall do").decode()), ["Article 1 A\nshall do"])


class Retrieval(unittest.TestCase):
    def test_bm25_finds_breach_clause(self):
        # test_bm25_finds_breach_clause(): BM25 search — بيتأكد إن البحث بيوصل لبند الاختراق
        docs = {c["id"]: c["title"] + " " + c["text"] for c in k.CLAUSES}
        self.assertIn(k.bm25("notify supervisory authority personal data breach", docs)[0][0], ("GDPR:Art. 33", "PDPL:Breach notification"))
        self.assertEqual(k.bm25("zzzz qqqq", docs), [])


class Seed(unittest.TestCase):
    def test_all_seven_frameworks_and_references_valid(self):
        # test_all_seven_frameworks_and_references_valid(): framework references — بيراجع الأطر السبعة وصحة المراجع
        self.assertEqual({c["fw"] for c in k.CLAUSES}, set(k.FRAMEWORKS))
        ids = {c["id"] for c in k.CLAUSES}
        self.assertEqual(len(ids), len(k.CLAUSES))
        self.assertTrue(all(a in ids and (b is None or b in ids) for a, b, _, _ in k.MAPPINGS))
        self.assertTrue(all(i in ids for c in k.CONTROLS for i in c["implements"]))
        self.assertTrue(all(r in k.RELATIONS for _, _, r, _ in k.MAPPINGS))
        self.assertEqual({r for _, _, r, _ in k.MAPPINGS}, set(k.RELATIONS))
        self.assertTrue(all(len(w) > 60 for _, _, _, w in k.MAPPINGS))

    def test_pdpl_marked_unverified(self):
        # test_pdpl_marked_unverified(): PDPL status — بيتأكد إن المرجع لسه متعلّم عليه إنه غير موثّق
        self.assertTrue(all("not yet verified" in c["citation_status"] for c in k.CLAUSES if c["fw"] == "PDPL"))


class Proposals(unittest.TestCase):
    def test_numeric_difference_is_partial_with_reason(self):
        # test_numeric_difference_is_partial_with_reason(): numeric mismatch — بيتأكد إن اختلاف الأرقام بينتج تطابق جزئي مع السبب
        new = dict(id="X:7", fw="X", title="Breach notice", text="notify breach within 48 hours", facets=["breach_notification"],
                   params={"breach_notify_hours": ["<=", 48]}, direction=None)
        out = k.propose(new, k.CLAUSES)
        gdpr = [o for o in out if o["b"] == "GDPR:Art. 33"][0]
        self.assertEqual(gdpr["relation"], "Partially Overlapping")
        self.assertIn("48", gdpr["rationale"])
        self.assertNotIn("Equivalent", {o["relation"] for o in out})

    def test_no_shared_topic_is_framework_specific(self):
        # test_no_shared_topic_is_framework_specific(): unique topic — بيتأكد إن الموضوع المنفرد بيفضل خاص بإطاره
        new = dict(id="X:1", fw="X", title="Zebra", text="zebra", facets=[], params={}, direction=None)
        self.assertEqual(k.propose(new, k.CLAUSES)[0]["relation"], "Framework-Specific")

    def test_retention_conflict_found(self):
        # test_retention_conflict_found(): retention conflict — بيكشف التعارض بين مدد الاحتفاظ
        pairs = {(c["a"], c["b"]) for c in k.conflicts(k.CLAUSES)}
        self.assertIn(("PCI-DSS:10.5.1", "GDPR:Art. 17"), pairs)
        self.assertTrue(all(a.split(":")[0] != b.split(":")[0] for a, b in pairs))


class Gaps(unittest.TestCase):
    maps = [dict(a=a, b=b, relation=r, status="proposed") for a, b, r, _ in k.MAPPINGS]

    def test_log_retention_gap_against_pci(self):
        # test_log_retention_gap_against_pci(): PCI gap — بيراجع نقص مدة الاحتفاظ بالسجلات
        g = k.gaps(k.CONTROLS, k.CLAUSES, self.maps)
        hit = [x for x in g["gaps"] if x["control"] == "C-LOG" and x["parameter"] == "log_retention_days"]
        self.assertTrue(hit and hit[0]["state"] == "gap" and hit[0]["actual"] == 90)

    def test_inherited_gap_through_mapping(self):
        # test_inherited_gap_through_mapping(): inherited gap — بيتأكد إن الفجوة بتنتقل عبر الربط
        g = k.gaps(k.CONTROLS, k.CLAUSES, self.maps)
        self.assertTrue(any(x["control"] == "C-IR" and x["clause"] == "GDPR:Art. 33" and x["via"] == "mapping" for x in g["gaps"]))

    def test_rejected_mapping_removes_reach(self):
        # test_rejected_mapping_removes_reach(): rejected link — بيتأكد إن رفض الربط بيقطع التغطية
        rej = [dict(m, status="rejected") for m in self.maps]
        g = k.gaps(k.CONTROLS, k.CLAUSES, rej)
        self.assertFalse(any(x["clause"] == "GDPR:Art. 33" and x["control"] == "C-IR" for x in g["gaps"]))

    def test_met_and_unmeasured(self):
        # test_met_and_unmeasured(): measurement status — بيفرّق بين الشرط المتحقق واللي لسه ما اتقاسش
        self.assertEqual(k.check_param(["<=", 72], 72), "met")
        self.assertEqual(k.check_param(["<=", 72], 73), "gap")
        self.assertEqual(k.check_param([">=", 5], None), "unmeasured")

    def test_drift_from_verified_finding(self):
        # test_drift_from_verified_finding(): verified drift — بيراجع كشف الانحراف من نتيجة مؤكدة
        d = k.drift([dict(finding_id="f", asset="a", cwe="CWE-306")], k.CONTROLS, k.CLAUSES)
        self.assertIn("C-MFA", {x["control"] for x in d})


class Policies(unittest.TestCase):
    def test_three_tiers_with_citations_and_strictest_limit(self):
        # test_three_tiers_with_citations_and_strictest_limit(): policy generation — بيراجع المستويات التلاتة والمراجع واختيار أشد حد
        ctl = [c for c in k.CONTROLS if c["id"] == "C-LOG"][0]
        tiers = k.policy_set(ctl, k.CLAUSES)
        self.assertEqual([t["tier"] for t in tiers], ["Executive Governance Policy", "Tactical Control Standard", "Operational SOP"])
        self.assertTrue(all("PCI-DSS:10.5.1" in t["clauses"] for t in tiers))
        self.assertIn("log_retention_days >= 365", tiers[1]["body"])

    def test_model_gaps(self):
        # test_model_gaps(): model governance — بيراجع كشف النواقص في ضوابط النموذج
        base = dict(pii_leaves_boundary=False, data_minimization="x", autonomy="advisory", autonomy_limit="", untrusted_input=False,
                    prompt_injection_controls="", status="active", last_evaluation="e")
        self.assertEqual(k.model_gaps(base), [])
        bad = dict(base, pii_leaves_boundary=True, autonomy="autonomous", untrusted_input=True, last_evaluation="")
        self.assertEqual(len(k.model_gaps(bad)), 4)


if __name__ == "__main__":
    unittest.main()
