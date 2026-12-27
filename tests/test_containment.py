"""Containment workflow with a fake firewall. Live proof is kept under evidence/live."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from blue import containment, ingest, web
from blue.lab import assets
from blue.store import Store, now

ASSET = next(k for k, a in assets.items() if a["role"] == "client")
IP = assets[ASSET]["ip_or_url"]
TARGETS = {"WS01": dict(asset=ASSET, ip=IP, role="client", criticality_tier=3)}


class Firewall:
    def __init__(self, broken=False):
        # __init__(): fake firewall starts open — بيبدأ الفايروول المزيّف مفتوح من غير بلوك
        self.target, self.blocked, self.calls, self.broken = IP, False, [], broken

    def precheck(self):
        # precheck(): record the precheck call — بيسجّل إن فيه precheck اتنادى
        self.calls.append("precheck")

    def apply(self):
        # apply(): block unless the fake is broken — بيحط البلوك إلا لو الفايروول المزيّف باظ
        self.calls.append("apply")
        self.blocked = not self.broken

    def readback(self):
        # readback(): report block state, lie if broken — بيرجّع حالة البلوك وبيكدب لو هو باظ
        return True if self.broken else self.blocked

    def rollback(self):
        # rollback(): undo the block — بيشيل البلوك ويرجّع الحال زي الأول
        self.calls.append("rollback")
        self.blocked = False
        return True


def context(key):
    # context(): build a fresh profile lookup — بيبني نتيجة بحث بروفايل طازة للأصل
    return dict(profile=dict(assets[key]), fetched=now(), ms=1)


class Containment(unittest.TestCase):
    def setUp(self):
        # setUp(): wire a temp db and test client — بيجهّز داتابيز مؤقتة وكلاينت للتست
        root = self.enterContext(tempfile.TemporaryDirectory())
        self.db = Store(str(Path(root) / "c.db"))
        self.enterContext(patch.object(web, "db", self.db))
        self.enterContext(patch.object(web, "LAB", True))
        self.enterContext(patch.object(web, "grc_profile", context))
        import json

        self.enterContext(patch.dict(os.environ, RESPONSE_TARGETS=json.dumps(TARGETS)))
        self.client = self.enterContext(TestClient(web.app, follow_redirects=False))
        with self.db.transaction():
            self.db.put("live_cases", "case", self.case())

    def case(self, state="investigating"):
        # case(): sample live case row — بيرجّع صف كيس تجريبي للاختبار
        stamp = "2026-01-01T00:00:00Z"
        return dict(
            id="case", state=state, revision=1, title="Failures", explanation="Five failures",
            source="Windows Security", score=0.9, start=stamp, latest=stamp, opened="2026-01-01T00:00:10Z",
            count=1, advice="Review", metrics=dict(events=1, failures=1, denials=0, sessions=0),
            evidence=[dict(event_id="e1", device="WS01", src_ip=None, timestamp_utc=stamp, code=1, kind="failure")],
        )

    def post(self, path, actor, **form):
        # post(): authenticated form POST helper — بيبعت النموذج ببيانات دخول المستخدم المحدد
        form.setdefault("csrf", web.password("csrf" + actor))
        return self.client.post(path, data=form, auth=(actor, web.password(actor))).status_code

    def ask(self, actor="analyst", **form):
        # ask(): request containment with defaults — بيطلب الاحتواء بقيم افتراضية
        return self.post("/incident/case/contain", actor, **dict(dict(revision=1, technique="T1110.001", ttl=30), **form))

    def row(self):
        # row(): first containment record — بيرجّع أول سجل احتواء من الداتابيز
        with self.db.transaction():
            return self.db.all(containment.KIND)[0]

    def execute(self, firewall, probe, **kw):
        # execute(): run the containment flow with a fake clock — بيشغّل خطوات الاحتواء بساعة مزيّفة
        ticks = iter(range(0, 10000, 20))
        containment.run(self.db, self.row(), firewall, probe, kw.pop("lookup", context), containment.inventory(),
                        web.secret, sleep=lambda s: None, clock=kw.pop("clock", None) or (lambda: __import__("time").time() + next(ticks)))
        return self.row()

    def test_two_people_then_verified_block_and_rollback(self):
        # test_two_people_then_verified_block_and_rollback(): two-person block then rollback — بيتأكد إن البلوك محتاج اتنين وبيترجّع بعد كده
        self.assertEqual(self.ask(), 303)
        key = self.row()["id"]
        self.assertEqual(self.post(f"/containment/{key}/approve", "analyst"), 403)
        self.assertEqual(self.post(f"/containment/{key}/approve", "approver", csrf="x"), 403)
        self.assertEqual(self.post(f"/containment/{key}/approve", "approver"), 303)
        self.assertEqual(self.post(f"/containment/{key}/approve", "approver"), 409)
        firewall = Firewall()
        row = self.execute(firewall, lambda: (not firewall.blocked, True))
        self.assertEqual(row["state"], "restored")
        self.assertEqual((row["before"], row["during"], row["after"]), ([True, True], [False, True], [True, True]))
        self.assertEqual(firewall.calls, ["precheck", "apply", "rollback"])
        with self.db.transaction():
            sent = sorted((o["payload"] for o in self.db.all("outbox")), key=lambda p: p["revision"])
        self.assertEqual([p["residual_status"] for p in sent], ["contained", "restored"])
        self.assertEqual(sent[0]["mttd_sec"], 10)
        self.assertIsNone(sent[0]["mttr_sec"])
        self.assertIsNotNone(sent[1]["mttr_sec"])
        page = self.client.get("/telemetry?view=response", auth=("approver", web.password("approver"))).text
        self.assertIn("Sent to GRC", page)
        self.execute(firewall, lambda: (True, True))
        self.assertEqual(firewall.calls.count("apply"), 1)

    def test_unproven_block_is_rolled_back_and_not_reported(self):
        # test_unproven_block_is_rolled_back_and_not_reported(): unproven block reverts, nothing sent — بيتأكد إن البلوك غير المثبت بيترجّع ومايتبعتش لبرّه
        for probes in ([(True, True), (True, True), (True, True)], [(True, True), (None, True), (True, True)],
                       [(True, True), (False, False), (True, True)]):
            with self.subTest(probes):
                with self.db.transaction():
                    self.db.sql("delete from records where kind=?", containment.KIND)
                self.ask()
                self.post(f"/containment/{self.row()['id']}/approve", "approver")
                firewall, seen = Firewall(broken=True), iter(probes)
                row = self.execute(firewall, lambda: next(seen))
                self.assertEqual(row["state"], "unverified-restored")
                self.assertIn("rollback", firewall.calls)
                with self.db.transaction():
                    self.assertFalse(self.db.all("outbox"))

    def test_refusals_never_touch_the_firewall(self):
        # test_refusals_never_touch_the_firewall(): refusals skip the firewall — بيتأكد إن الرفض مابيلمسش الفايروول خالص
        self.ask()
        self.post(f"/containment/{self.row()['id']}/approve", "approver")
        firewall = Firewall()
        stale = lambda k: dict(profile=None, fetched=now(), ms=1)
        self.assertEqual(self.execute(firewall, lambda: (True, True), lookup=stale)["state"], "refused")
        with self.db.transaction():
            row = self.row_in()
            row.update(state="approved")
            row["signed"]["token"]["expires"] = 0
            self.db.put(containment.KIND, row["id"], row, True)
        self.assertEqual(self.execute(firewall, lambda: (True, True))["state"], "refused")
        self.assertEqual(firewall.calls, [])

    def row_in(self):
        # row_in(): first record inside a transaction — بيرجّع أول سجل جوّه الترانزاكشن
        return self.db.all(containment.KIND)[0]

    def test_request_rules(self):
        # test_request_rules(): validate request constraints and roles — بيتأكد من قواعد طلب الاحتواء والصلاحيات
        self.assertEqual(self.ask(technique="T9999"), 422)
        self.assertEqual(self.ask(ttl=9999), 422)
        self.assertEqual(self.ask(revision=2), 409)
        self.assertEqual(self.ask(actor="approver"), 403)
        with patch.object(containment, "PROTECTED", {IP}):
            self.assertEqual(self.ask(), 303)
        self.assertEqual(self.row()["state"], "deny")
        self.assertEqual(self.ask(), 303)
        self.assertEqual(self.ask(), 409)
        with self.db.transaction():
            self.db.put("live_cases", "case", self.case("open"), True)
        self.assertEqual(self.ask(), 409)
        self.assertIn("Containment", self.client.get("/incident/case", auth=("analyst", web.password("analyst"))).text)

    def test_restart_removes_a_leftover_block(self):
        # test_restart_removes_a_leftover_block(): recovery clears a stale block — بيتأكد إن إعادة التشغيل بتشيل بلوك قديم ناسي
        self.ask()
        firewall = Firewall()
        firewall.blocked = True
        row = dict(self.row(), state="active")
        containment.recover(self.db, row, firewall, lambda: (True, True))
        self.assertFalse(firewall.blocked)
        self.assertEqual(self.row()["state"], "unverified-restored")


class BoundedReads(unittest.TestCase):
    def setUp(self):
        # setUp(): temp store for bounded reads — بيجهّز store مؤقت لاختبارات القراءة المحدودة
        root = self.enterContext(tempfile.TemporaryDirectory())
        self.db = Store(str(Path(root) / "b.db"))

    def test_quiet_source_survives_a_busy_one(self):
        # test_quiet_source_survives_a_busy_one(): a busy feed never buries a quiet one — بيتأكد إن المصدر المزنوق مايدفنش المصدر الهادي
        with self.db.transaction():
            for i in range(50):
                self.db.put("events", f"f{i}", dict(source="FortiGate", kind="denied", timestamp_utc=f"2026-01-01T00:00:{i:02d}Z"))
            self.db.put("events", "l", dict(source="Linux auth", kind="session", timestamp_utc="2025-01-01T00:00:00Z"))
            self.assertEqual(self.db.tally("events", "source"), {"FortiGate": 50, "Linux auth": 1})
            self.assertEqual(len(self.db.recent("events", source="FortiGate", limit=10)), 10)
            self.assertEqual(self.db.recent("events", source="FortiGate", limit=1)[0]["timestamp_utc"], "2026-01-01T00:00:49Z")
            self.assertEqual(self.db.prune("events", "FortiGate", 20), 30)
            self.assertEqual(self.db.prune("events", "Linux auth", 20), 0)
            self.assertEqual(self.db.tally("events", "source"), {"FortiGate": 20, "Linux auth": 1})
            plan = self.db.sql("explain query plan select value from records where kind='events' and json_extract(value,'$.source')=?", "x").fetchall()
            self.assertIn("events_at", str(plan))

    def test_heartbeat(self):
        # test_heartbeat(): heartbeat auth and schema — بيتأكد من auth و schema نبضة الكولكتور
        beat = dict(received=9, stored=1, out_of_scope=7, rejected=1, dropped=0)
        with patch.object(ingest, "db", self.db), patch.dict(os.environ, SYNTHETIC_LAB="yes", BLUE_SECRET="s"):
            import hmac

            client = TestClient(ingest.app)
            auth = lambda n: (n, hmac.digest(b"s", n.encode(), "sha256").hex()[:24])
            self.assertEqual(client.post("/api/v1/heartbeat", json=beat, auth=auth("FortiGate")).status_code, 200)
            self.assertEqual(client.post("/api/v1/heartbeat", json=dict(beat, x=1), auth=auth("FortiGate")).status_code, 422)
            self.assertEqual(client.post("/api/v1/heartbeat", json=beat, auth=auth("LIN01")).status_code, 403)
            bad = dict(vendor="FortiGate", unparsed="KeyError", bytes=3, sha256="0" * 64)
            self.assertEqual(client.post("/api/v1/telemetry", json=bad, auth=auth("FortiGate")).status_code, 422)
        with self.db.transaction():
            self.assertEqual(self.db.get("feed_contact", "FortiGate")["collector"], beat)
            self.assertEqual(len(self.db.all("quarantine")), 1)

    def test_collector_scope(self):
        # test_collector_scope(): collector keeps only in-scope flows — بيتأكد إن الكولكتور بياخد اللي في النطاق بس
        import importlib.util

        spec = importlib.util.spec_from_file_location("collector", "lab/ct/syslog-collector.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        for src, dst, keep in (("172.16.1.50", "8.8.8.8", False), ("172.16.1.4", "8.8.8.8", True),
                               ("192.0.2.1", "10.41.20.20", True), (None, None, False)):
            self.assertIs(module.in_scope(dict(src_ip=src, dst_ip=dst)), keep)


if __name__ == "__main__":
    unittest.main()
