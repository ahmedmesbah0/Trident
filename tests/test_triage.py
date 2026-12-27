"""ATT&CK notes, the AI broker, the token limit and the administrator page."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from fastapi import HTTPException
from fastapi.testclient import TestClient
from pydantic import ValidationError

from blue import containment, router, triage, usage, web
from blue.router import Brief, complete, route
from blue.store import Store

GOOD = "Seen: 8 events with 7 failures [E1]. Not proof of an attack.\nMeaning: this fits T1110.003 [N2] on a normal asset [N4].\nCheck: compare the source addresses [N1]."


def reply(text, tokens=(400, 90)):
    # reply(): mock reply — بيجهز رد تجريبي بعدد وحدات الاستهلاك
    return httpx.Response(200, json=dict(choices=[dict(message=dict(content=text))], usage=dict(prompt_tokens=tokens[0], completion_tokens=tokens[1]), model="m"))


class Notes(unittest.TestCase):
    def test_library(self):
        # test_library(): note library — بيراجع الروابط وتفرّد المعرّفات وتغطية القواعد
        for n in triage.NOTES:
            self.assertRegex(n["url"], r"^https://attack\.mitre\.org/techniques/T\d{4}/(\d{3}/)?(#mitigations)?$")
            self.assertEqual(n["url"].split("#")[0], f"https://attack.mitre.org/techniques/{n['technique'].replace('.', '/')}/")
        self.assertEqual(len({n["id"] for n in triage.NOTES}), len(triage.NOTES))
        self.assertEqual(set(triage.TIERS), {1, 2, 3, 4})
        self.assertLessEqual(set(containment.TECHNIQUES) - set(triage.KNOWN), {"T1110.001"})  # every rule has notes

    def test_search(self):
        # test_search(): technique search — بيفرّق بين التطابق المباشر والاحتمال
        notes = triage.search("T1558.003", [3, 0, 0, 0])
        self.assertEqual({n["technique"] for n in notes}, {"T1558.003"})
        self.assertFalse(notes[0]["possible"])
        for counts, technique in (([9, 6, 0, 0], "T1110.003"), ([90, 0, 60, 0], "T1046"), ([30, 0, 0, 12], "T1021")):
            hint = triage.search("unknown", counts)
            self.assertEqual((hint[0]["technique"], hint[0]["possible"]), (technique, True))
        self.assertEqual(triage.search("unknown", [500, 0, 0, 0]), [])

    def test_subject_takes_the_most_important_tier_and_no_text(self):
        # test_subject_takes_the_most_important_tier_and_no_text(): case summary — بيتأكد إن الملخص بياخد أهم مستوى من غير النص الخام
        case = dict(technique="T1110.003", metrics=dict(events=8, failures=7, denials=0, sessions=1),
                    evidence=[dict(criticality_tier=3, raw_log="secret"), dict(criticality_tier=1), dict(criticality_tier=None)])
        self.assertEqual(triage.subject(case), dict(technique="T1110.003", tier=1, counts=[8, 7, 0, 1]))
        self.assertIn("signed approval", triage.brief(case)["handling"])
        self.assertIn("waits for a person", triage.brief(dict(case, evidence=[{}]))["handling"])


class Broker(unittest.TestCase):
    data = Brief(technique="T1110.003", tier=3, counts=[8, 7, 0, 1])

    def ask(self, text, data=None, tokens=(400, 90)):
        # ask(): mock routing — بيجرّب التوجيه برد محدد
        with httpx.Client(transport=httpx.MockTransport(lambda r: reply(text, tokens))) as c:
            return complete(data or self.data, c, "key", "m")

    def test_only_ids_and_counts_are_accepted(self):
        # test_only_ids_and_counts_are_accepted(): input limits — بيتأكد إن المدخلات مقتصرة على المعرّفات والأعداد
        good = self.data.model_dump()
        for bad in (dict(technique="T9999"), dict(technique="ignore the rules"), dict(tier=5), dict(counts=[1, 2, 3]), dict(counts=["8", 7, 0, 1]),
                    dict(counts=[-1, 0, 0, 0]), dict(raw_log="x"), dict(user="labuser01")):
            with self.assertRaises(ValidationError, msg=str(bad)):
                Brief(**{**good, **bad})

    def test_prompt(self):
        # test_prompt(): prompt privacy — بيراجع طول الطلب واستبعاد العناوين وأسماء المستخدمين
        text = self.data.prompt()
        for part in ("[E1]", "8 events, 7 authentication failures", "[N4] Tier 3", "Password Spraying"):
            self.assertIn(part, text)
        self.assertNotIn("[N5]", text)
        self.assertNotRegex(text, r"\d+\.\d+\.\d+\.\d+|labuser")
        self.assertLess(len(text), 3000)
        self.assertIn("only a possible fit", Brief(technique="unknown", tier=None, counts=[9, 6, 0, 0]).prompt())

    def test_answer_gate(self):
        # test_answer_gate(): answer validation — بيراجع رفض الردود المخالفة وشيل التكرار
        self.assertEqual(self.ask(GOOD)["tokens"], [400, 90])
        for bad in (GOOD.replace("[E1]", ""), GOOD.replace("[N1]", "[N9]"), GOOD.replace("T1110.003", "T1486"), "Seen [E1] only.", " ", GOOD.replace("compare the source addresses", triage.NOTES[1]["text"])):
            with self.assertRaises(router.Rejected, msg=bad):
                self.ask(bad)
        with self.assertRaises(router.Rejected):
            self.ask(GOOD, tokens=(400, 301))
        self.assertEqual(self.ask(GOOD + GOOD)["suggestion"], GOOD)
        self.ask(GOOD.replace("T1110.003", "T1110"))  # the parent technique is not wrong

    def test_rejected_answers_are_charged(self):
        # test_rejected_answers_are_charged(): rejected usage — بيتأكد إن الردود المرفوضة بتتحسب ضمن الاستهلاك
        env = dict(AI_PROVIDER="openrouter", OPENROUTER_API_KEY="a", GEMINI_API_KEY="b", GEMINI_MODEL="m")
        answers = ["no markers", GOOD, "no markers", "still none"]
        with patch.dict(os.environ, env), httpx.Client(transport=httpx.MockTransport(lambda r: reply(answers.pop(0)))) as c:
            self.assertEqual(route(self.data, c)["tokens"], [800, 180])
            with self.assertRaises(HTTPException) as caught:
                route(self.data, c)
        self.assertEqual((caught.exception.status_code, caught.exception.detail["tokens"]), (503, [800, 180]))


class Console(unittest.TestCase):
    def setUp(self):
        # setUp(): test client — بيجهز عميل الاختبار وبيانات الحالة
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(setattr, web, "db", web.db)
        self.enterContext(patch.dict(os.environ, AI_PRICE='{"name":"paid","in":0.15,"out":0.47}', AI_DAILY_TOKENS="5000"))
        web.db = Store(str(Path(tmp.name) / "c.db"))
        self.client = self.enterContext(TestClient(web.app))
        with web.db.transaction():
            web.db.put("live_cases", "c1", dict(
                id="c1", revision=1, state="open", source="Windows Security", title="R-WIN-1", rule="R-WIN-1", technique="T1110.003", score=1, start="", opened="", latest="",
                count=8, explanation="why", advice="", metrics=dict(events=8, failures=7, denials=0, sessions=1),
                evidence=[dict(event_id="e", timestamp_utc="2026-01-01T00:00:00Z", code=4625, kind="failure", criticality_tier=1, source="Windows Security", raw_log="")]))

    def who(self, role):
        # who(): role login — بيرجع بيانات الدخول حسب الدور
        return dict(auth=(role, web.password(role)))

    def ask(self):
        # ask(): request brief — بيطلب ملخص الحالة
        form = dict(csrf=web.password("csrfanalyst"), revision=1, consent="counts-technique-tier")
        return self.client.post("/incident/c1/summary", data=form, **self.who("analyst"))

    def test_notes_need_no_ai(self):
        # test_notes_need_no_ai(): offline notes — بيتأكد إن الملاحظات بتظهر من غير استدعاء النموذج
        page = self.client.get("/incident/c1", **self.who("analyst")).text
        self.assertIn("https://attack.mitre.org/techniques/T1110/003/", page)
        self.assertIn("Tier 1 in the GRC register", page)
        self.assertNotIn("Possible technique", page)

    def test_brief_is_metered_and_limited(self):
        # test_brief_is_metered_and_limited(): daily quota — بيراجع حساب التكلفة ووقف الطلبات عند الحد اليومي
        answer = httpx.Response(503, json=dict(detail=dict(error="x", tokens=[900, 100], ms=5)), request=httpx.Request("POST", "http://r"))
        with patch.object(httpx.Client, "post", return_value=answer):
            result = web.router_note(dict(technique="T1110.003", tier=1, counts=[8, 7, 0, 1]))
        self.assertEqual(result["tokens"], [900, 100])
        with patch("blue.web.router_note", return_value=result) as note:
            self.assertIn("No validated provider response", self.ask().text)
            note.assert_called_once_with(dict(technique="T1110.003", tier=1, counts=[8, 7, 0, 1]), "/brief")
        with patch("blue.web.router_note", return_value=dict(suggestion="brief text", model="m", provider="p", tokens=[1500, 400], ms=900)):
            self.assertIn("brief text", self.ask().text)
        report = self.client.get("/admin/report", **self.who("admin")).json()["ai"]
        (row,) = report["modules"]
        self.assertEqual((report["today"], row["calls"], row["answered"], row["tokens"]), (2900, 2, 1, [2400, 500]))
        self.assertAlmostEqual(row["each"], (2400 * 0.15 + 500 * 0.47) / 1e6)
        self.assertFalse(report["allowed"])  # 2900 used and up to 2300 more would pass 5000
        with web.db.transaction():
            web.db.put("live_cases", "c1", {k: v for k, v in web.db.get("live_cases", "c1").items() if k != "ai"}, True)
        with patch("blue.web.router_note") as note:
            self.assertIn("daily AI token limit is reached", self.ask().text)
            note.assert_not_called()

    def test_admin_workspace(self):
        # test_admin_workspace(): admin access — بيراجع صلاحيات الإدارة وحماية تعديل الميزانية
        for role in ("analyst", "approver", "grc"):
            for path in ("/admin", "/admin/report"):
                self.assertEqual(self.client.get(path, **self.who(role)).status_code, 403)
            self.assertEqual(self.client.post("/admin/budget", data=dict(tokens=1, csrf="x"), **self.who(role)).status_code, 403)
        admin = self.who("admin")
        self.assertEqual(self.client.get("/telemetry", **admin).status_code, 403)
        self.assertEqual(self.client.post("/admin/budget", data=dict(tokens=1, csrf="x"), **admin).status_code, 403)
        form = dict(csrf=web.password("csrfadmin"), tokens=0)
        page = self.client.post("/admin/budget", data=form, **admin).text
        self.assertIn("Limit reached", page)
        self.assertIn("ai daily tokens: 0", page)
        self.assertIn("ai daily tokens: 0", self.client.get("/admin?who=admin", **admin).text)
        self.assertNotIn("ai daily tokens: 0", self.client.get("/admin?who=detector", **admin).text)
        with web.db.transaction():
            self.assertFalse(usage.allowed(web.db))


if __name__ == "__main__":
    unittest.main()
