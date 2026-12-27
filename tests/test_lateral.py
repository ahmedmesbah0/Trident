"""The log-on graph: what it learns, what it scores and how a case is explained."""

import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from blue import lateral
from blue.store import Store

HOSTS = {"WS01": "10.1.0.1", "DC01": "10.1.0.2", "LIN01": "10.1.0.3", "LIN02": "10.1.0.4", "SRV": "10.1.0.5"}
MAP = json.dumps({k: name for name, ip in HOSTS.items() for k in (name, ip)})
NOW = datetime.now(timezone.utc)


class Graph(unittest.TestCase):
    def setUp(self):
        # setUp(): temp graph db with an asset map — بيجهّز داتابيز جراف مؤقتة وخريطة أصول
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.enterContext(patch.dict(os.environ, ASSET_MAP=MAP))
        self.db = Store(str(Path(tmp.name) / "g.db"))
        self.n = 0

    def go(self, who, src, dst, minute, **more):
        # go(): record one remote log-on and observe it — بيسجّل تسجيل دخول عن بُعد ويعديه على الجراف
        self.n += 1
        e = dict(dict(event_id=f"e{self.n}", source="Linux auth", vendor="Linux auth", kind="remote", user=who, src_ip=HOSTS.get(src, src),
                      device=dst, timestamp_utc=(NOW + timedelta(minutes=minute)).isoformat().replace("+00:00", "Z"), criticality_tier=3), **more)
        with self.db.transaction():
            self.db.put("events", e["event_id"], e)
            return lateral.observe(self.db, e)

    def case(self, key):
        # case(): fetch a live case by key — بيجيب كيس بالمفتاح من الداتابيز
        with self.db.transaction():
            return self.db.get("live_cases", key)

    def test_chain_opens_one_explained_case(self):
        # test_chain_opens_one_explained_case(): a chain opens one explained case — بيتأكد إن السلسلة بتفتح كيس واحد مشروح
        self.assertIsNone(self.go("Zoe", "WS01", "LIN02", 0))
        key = self.go("zoe", "LIN02", "LIN01", 1)
        case = self.case(key)
        self.assertEqual(case["route"], ["WS01", "LIN02", "LIN01"])
        self.assertIn("a chain WS01 to LIN02 to LIN01 (+1.5)", case["explanation"])
        self.assertEqual((case["technique"], case["count"], case["score"]), ("T1021", 2, 0.8347))
        self.assertNotIn("zoe", case["explanation"].casefold())
        self.assertEqual(self.go("zoe", "WS01", "DC01", 2), key)
        self.assertEqual(self.go("zoe", "WS01", "DC01", 3), key)
        self.assertEqual((self.case(key)["revision"], self.case(key)["count"]), (2, 3))  # the repeated path changes nothing

    def test_wide_movement_and_order(self):
        # test_wide_movement_and_order(): order matters for a chain — بيتأكد إن ترتيب القفزات لازم للسلسلة
        self.assertIsNone(self.go("zoe", "WS01", "DC01", 0))
        self.assertIsNone(self.go("zoe", "WS01", "LIN02", 1))
        self.assertTrue(self.go("zoe", "WS01", "LIN01", 2))
        # LIN02 to LIN01 before WS01 to LIN02 is no chain, and a return to the first host is none either.
        line = lambda s, d, m: dict(src=s, dst=d, since=(NOW + timedelta(minutes=m)).isoformat())
        self.assertEqual(len(lateral.longest([line("LIN02", "LIN01", 0), line("WS01", "LIN02", 1)])), 2)
        self.assertEqual(len(lateral.longest([line("WS01", "DC01", 0), line("DC01", "WS01", 1)])), 2)

    def test_known_paths_stay_quiet(self):
        # test_known_paths_stay_quiet(): learned paths raise no case — بيتأكد إن المسارات المعروفة مابتفتحش كيس
        for m, (s, d) in enumerate([("WS01", "LIN02"), ("LIN02", "LIN01"), ("WS01", "DC01")]):
            self.assertIsNone(self.go("adam", s, d, m * 20))
        for m in range(3):
            self.assertIsNone(self.go("adam", "WS01", "LIN02", 100 + m))
            self.assertIsNone(self.go("adam", "LIN02", "LIN01", 100 + m))
        # The same routes are weaker evidence for a new colleague, because the host pairs are normal here.
        self.assertIsNone(self.go("mona", "WS01", "LIN02", 110))
        self.assertIsNone(self.go("mona", "LIN02", "LIN01", 111))

    def test_attack_is_not_learned_until_a_person_says_so(self):
        # test_attack_is_not_learned_until_a_person_says_so(): learning needs a human benign call — بيتأكد إن النظام مايتعلّمش الهجمة غير لما حد يقول إنها سليمة
        self.go("zoe", "WS01", "LIN02", 0)
        first = self.go("zoe", "LIN02", "LIN01", 1)
        self.go("zoe", "WS01", "LIN02", 60)
        second = self.go("zoe", "LIN02", "LIN01", 61)
        self.assertTrue(second and second != first)
        for key in (first, second):
            with self.db.transaction():
                self.db.put("live_cases", key, dict(self.db.get("live_cases", key), state="benign"), True)
        self.assertIsNone(self.go("zoe", "WS01", "LIN02", 62))
        self.assertIsNone(self.go("zoe", "LIN02", "LIN01", 63))

    def test_learns_from_stored_events_and_ignores_the_rest(self):
        # test_learns_from_stored_events_and_ignores_the_rest(): learn from stored, ignore noise — بيتأكد إنه بيتعلّم من المخزّن ويتجاهل الباقي
        with self.db.transaction():
            old = dict(event_id="old", source="Windows Security", kind="session", user="svc", src_ip="10.1.0.9", device="DC01",
                       timestamp_utc=(NOW - timedelta(days=1)).isoformat().replace("+00:00", "Z"))
            self.db.put("events", "old", old)
        for more in (dict(kind="failure"), dict(src_ip=None), dict(user=None), dict(source="FortiGate"), dict(src_ip=HOSTS["DC01"])):
            self.assertIsNone(self.go("svc", "WS01", "DC01", 0, **more))
        self.assertIsNone(self.go("svc", "10.1.0.9", "DC01", 1))
        with self.db.transaction():
            view = lateral.picture(self.db)
        self.assertEqual([(x["src"], x["dst"], x["count"], x["state"]) for x in view["lines"]], [("10.1.0.9", "DC01", 2, "known")])


if __name__ == "__main__":
    unittest.main()
