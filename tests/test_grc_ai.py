import json
import os
import tempfile
import unittest
from unittest import mock

import httpx
from fastapi.testclient import TestClient

from blue import grc_ai, usage
from blue.store import Store

TOKEN = "t" * 32


class Broker(unittest.TestCase):
    def setUp(self):
        # setUp(): start the broker app with a token and budget — بيشغّل تطبيق البروكر بتوكن وميزانية توكنز
        self.dir = tempfile.TemporaryDirectory()
        env = dict(DATABASE_URL=os.path.join(self.dir.name, "x.db"), GRC_AI_TOKEN=TOKEN, OPENROUTER_API_KEY="k", AI_DAILY_TOKENS="20000")
        self.env = mock.patch.dict(os.environ, env)
        self.env.start()
        self.addCleanup(self.dir.cleanup)
        self.addCleanup(self.env.stop)
        self.sent = []
        self.api = TestClient(grc_ai.app)

    def post(self, task, data, answer=None, subject="", token=TOKEN):
        # post(): call a broker task through a mocked provider — بينادي تاسك على البروكر مع مزوّد مزيّف
        def provider(client, url, **kw):
            # provider(): capture payload and fake a reply — بيمسك الـ payload ويرجّع رد مزيّف من المزوّد
            self.sent.append(kw["json"])
            return httpx.Response(200, request=httpx.Request("POST", url), json=dict(model="m", usage=dict(prompt_tokens=10, completion_tokens=5), choices=[dict(message=dict(content=json.dumps(answer)))]))
        with mock.patch.object(httpx.Client, "post", provider) if answer is not None else mock.patch.object(httpx.Client, "post", side_effect=httpx.ConnectError("x")):
            # the test client sends through request(), so only the provider call is replaced
            return self.api.request("POST", "/task/" + task, json=dict(data=data, subject=subject), headers={"Authorization": "Bearer " + token})

    def test_token_task_and_size(self):
        # test_token_task_and_size(): bad token, task or size refused — بيتأكد إن التوكن الغلط أو التاسك أو الحجم بيترفض
        self.assertEqual(self.post("ask", {}, {}, token="x").status_code, 401)
        self.assertEqual(self.post("anything", {}, {}).status_code, 404)
        self.assertEqual(self.post("ask", {"q": "x" * 50000}, {}).status_code, 413)
        self.assertEqual(self.sent, [])

    def test_answer_is_metered_and_addresses_are_removed(self):
        # test_answer_is_metered_and_addresses_are_removed(): meter tokens and strip PII — بيتأكد إن التوكنز بتتحسب والعناوين الخاصة بتتشال
        r = self.post("ask", {"question": "mail a.b@example.org from 10.41.20.41 or +20 100 123 4567"}, dict(reading=[], answer=[]))
        self.assertEqual(r.status_code, 200)
        text = self.sent[0]["messages"][1]["content"]
        for private in ("example.org", "10.41", "123"):
            self.assertNotIn(private, text)
        db = Store()
        with db.transaction():
            self.assertEqual(usage.spent(db), 15)

    def test_wrong_form_and_dead_provider_are_refused(self):
        # test_wrong_form_and_dead_provider_are_refused(): bad shape or dead provider refused — بيتأكد إن الشكل الغلط أو المزوّد الميت بيترفض
        self.assertEqual(self.post("ask", {}, dict(text="hello")).status_code, 503)
        self.assertEqual(self.post("ask", {}).status_code, 503)

    def test_provider_limit_is_named(self):
        # test_provider_limit_is_named(): surface the provider 429 to the caller — بيتأكد إن حد المزوّد 429 بيتقال للمستخدم
        full = httpx.HTTPStatusError("x", request=httpx.Request("POST", "https://x"), response=httpx.Response(429))
        with mock.patch.object(grc_ai, "complete", side_effect=full):
            r = self.api.request("POST", "/task/ask", json=dict(data={}), headers={"Authorization": "Bearer " + TOKEN})
        self.assertEqual((r.status_code, "provider" in r.json()["detail"]), (429, True))

    def test_daily_limit(self):
        # test_daily_limit(): daily token cap blocks calls — بيتأكد إن سقف التوكنز اليومي بيوقف النداء
        with mock.patch.dict(os.environ, AI_DAILY_TOKENS="100"):
            self.assertEqual(self.post("ask", {}, dict(reading=[], answer=[])).status_code, 429)
        self.assertEqual(self.sent, [])

    def test_only_released_incidents(self):
        # test_only_released_incidents(): AAR only for released lab cases — بيتأكد إن الـ AAR للكيسات الـ lab المطلّعة بس
        db = Store()
        good = dict(summary=[], possible_causes=[], updates=[])
        with db.transaction():
            for name, source in (("lab", "Linux"), ("prod", "FortiGate")):
                db.put("live_cases", name, dict(id=name, source="Linux", evidence=[dict(source=source)]))
                db.put("incidents", name + ":1", dict(incident_id=name, xai=dict(alert_id=name)))
        self.assertEqual([self.post("aar", {}, good, s).status_code for s in ("lab", "prod", "unknown")], [200, 403, 403])


if __name__ == "__main__":
    unittest.main()
