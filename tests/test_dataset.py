"""The DNS sensor of the lab firewall, the tunnel rule on it, and the labelled dataset tools."""

import copy
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import evaluate_lab
from blue.correlation import matches
from blue.events import name_entropy
from blue.perimeter_live import opnsense
from blue.store import Store

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lab" / "dataset"))
import plan as planner  # noqa: E402

LIMITS = {"U": 5, "N": 20, "E": 3.5}
HEAD = "<30>1 2026-12-26T03:11:{:02}+00:00 OPNsense.internal {} 95150 - [meta sequenceId=\"55\"] "


def query(second, name, client="10.41.20.41"):
    # query(): craft a DNS resolver syslog line — بيركّب سطر syslog لاستعلام DNS من الفايروول
    return opnsense(HEAD.format(second, "unbound") + f"[95150:1] info: {client} {name}. A IN")


def flow(second, client="10.41.20.41"):
    # flow(): craft a filterlog flow line — بيركّب سطر filterlog لفلو على البوابة
    return opnsense(HEAD.format(second, "filterlog") + f"91,,,x,vtnet0,match,pass,in,4,0x0,,64,1,0,DF,17,udp,58,{client},10.41.20.1,50000,53,38")


class Sensor(unittest.TestCase):
    def test_resolver_lines(self):
        """The line format was captured from the lab firewall."""
        # test_resolver_lines(): parse resolver lines and entropy — بيتأكد من تحليل سطور الـ resolver وحساب العشوائية
        e = query(7, "MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U.exfil.trident.test")
        self.assertEqual((e["kind"], e["src_ip"], e["dst_ip"], e["qname"][-19:]), ("dns", "10.41.20.41", "10.41.20.1", ".exfil.trident.test"))
        self.assertEqual(e["timestamp_utc"], "2026-12-26T03:11:07+00:00")
        self.assertGreater(e["dns_entropy"], 3.5)
        self.assertIsNone(query(7, "vuxml.freebsd.org", "127.0.0.1"))
        self.assertIsNone(query(7, "vuxml.freebsd.org", "10.41.20.1"))
        self.assertIsNone(opnsense(HEAD.format(7, "unbound") + "[95150:0] info: start of service (unbound 1.24.0)."))

    def test_long_ordinary_names_are_not_random(self):
        # test_long_ordinary_names_are_not_random(): long normal names score low entropy — بيتأكد إن الأسماء الطويلة العادية عشوائيتها واطية
        self.assertLess(name_entropy("fileserver-eu.corp.trident.test."), LIMITS["E"])
        self.assertLess(name_entropy(""), 1)

    def test_tunnel_rule(self):
        # test_tunnel_rule(): a DNS tunnel fires R-NET-1 — بيتأكد إن نفق الـ DNS بيولّع قاعدة R-NET-1 والعادي لأ
        import base64

        label = lambda i: base64.b32encode(bytes((i * 37 + k * 91) % 256 for k in range(20))).decode()
        tunnel = [e for i in range(22) for e in (flow(i), query(i, label(i) + ".exfil.trident.test"))]
        hits = list(matches(tunnel, LIMITS, set()))
        self.assertTrue(hits)
        self.assertEqual({h[0] for h in hits}, {"R-NET-1"})
        self.assertEqual(len(hits[0][2]), 21)
        normal = [e for i in range(40) for e in (flow(i), query(i, f"img{i}.corp.trident.test"))]
        self.assertFalse(list(matches(normal, LIMITS, set())))
        # The other client's flow, and a query seen by two sensors, prove nothing.
        self.assertFalse(list(matches(tunnel[1::2] + [flow(40, "10.41.20.42")], LIMITS, set())))
        half = [e for e in tunnel[:24] if e["kind"] == "dns"]
        twice = half + [dict(e, vendor="FortiGate") for e in half]
        self.assertFalse(list(matches(twice + [flow(40)], LIMITS, set())))

    def test_one_new_record_costs_less_and_finds_the_same(self):
        # test_one_new_record_costs_less_and_finds_the_same(): incremental match equals full scan — بيتأكد إن المطابقة بسجل واحد جديد بتطلّع نفس نتيجة الكل وأرخص
        import random

        rng = random.Random(7)
        base = datetime(2026, 12, 26, tzinfo=timezone.utc)
        rows = []
        for i in range(260):
            kind = rng.randrange(4)
            common = dict(event_id=str(i), timestamp_utc=(base + timedelta(seconds=rng.randrange(700))).isoformat(), src_ip="10.41.20.41", dst_ip="10.41.20.1",
                          user=f"u{rng.randrange(8)}", device="d", audit_key=None, process=None, qname=None, dns_entropy=0, dstport="53")
            rows.append(dict(common, **[
                dict(vendor="Windows Security", kind="failure", code=4625),
                dict(vendor="Windows Security", kind="session", code=4624),
                dict(vendor="Linux auditd", kind="process", code=0, process=rng.choice("ab"), audit_key=rng.choice(["cron", "sudoers", "rootcmd"])),
                dict(vendor="OPNsense", kind=rng.choice(["dns", "connection"]), code=0, qname="x.exfil.test", dns_entropy=4),
            ][kind]))
        limits = {"U": 3, "N": 4, "E": 3.5}
        flat = lambda found: sorted((r, [e["event_id"] for e in g]) for r, _, g in found)
        everything = list(matches(rows, limits, {"u1"}))
        self.assertEqual({r for r, _, _ in everything}, {"R-WIN-1", "R-LIN-1", "R-LIN-2", "R-NET-1"})
        for new in rng.sample(rows, 25):
            self.assertEqual(flat(m for m in everything if new in m[2]), flat(m for m in matches(rows, limits, {"u1"}, new) if new in m[2]))


class Dataset(unittest.TestCase):
    def test_plan(self):
        # test_plan(): plan is deterministic and balanced — بيتأكد إن خطة الداتاسِت ثابتة ومتوازنة الليبلز
        plan = planner.build()
        self.assertEqual(plan, json.loads((ROOT / "lab/dataset/plan.json").read_text()))
        self.assertEqual(len({r["run"] for r in plan["runs"]}), len(plan["runs"]))
        for split in planner.SPLITS:
            for p in planner.VARIANTS:
                n = [sum(len(r["steps"]) for r in plan["runs"] if (r["split"], r["platform"], r["label"]) == (split, p, k)) for k in (0, 1)]
                self.assertEqual(n[0], n[1])
        for p in planner.VARIANTS:
            sent = planner.orders(plan, p)
            self.assertEqual({k for r in sent for k in r}, {"run", "minute", "steps"})
            minutes = [r["minute"] for r in sent]
            self.assertEqual(len(minutes), len(set(minutes)))
            self.assertTrue(all(3 <= s[0] <= 53 for r in sent for s in r["steps"]))

    def test_evaluator(self):
        # test_evaluator(): evaluator holds out and catches leakage — بيتأكد إن المقيّم بيحجز held-out وبيمسك أي تسريب بين المجموعات
        begin = datetime(2026, 12, 26, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as d:
            url = d + "/ds.db"
            db, manifest = Store(url), []
            with db.transaction():
                for n in range(48):
                    split, bad = ("train", "validation", "held-out")[n % 3], n % 2
                    ids = []
                    for i in range(8 if bad else 2):
                        key = f"{n}-{i}"
                        stamp = begin + timedelta(minutes=n, seconds=i)
                        db.put("events", key, dict(
                            event_id=key, fingerprint=key, source="Windows Security", vendor="Windows Security", device="DC01", kind="failure" if bad else "session",
                            code=4625 if bad else 4624, user=f"u{i}", src_ip="10.41.20.31", dst_ip=None, dstport=None, qname=None, audit_key=None, process=None,
                            dns_entropy=0, timestamp_utc=stamp.isoformat().replace("+00:00", "Z")))
                        db.put("tags", key, {"X-Exercise-Run-ID": f"r{n}", "X-Attack-Stage": "t"})
                        ids.append(key)
                    manifest.append(dict(run=f"r{n}", split=split, label=bad, variant="t", platform="windows", event_ids=ids))
            path, choice = Path(d, "m.json"), Path(d, "c.json")
            path.write_text(json.dumps(manifest))
            with patch.dict(os.environ, DATABASE_URL=url, RULE_LIMITS=json.dumps(LIMITS)):
                first = evaluate_lab.main(path)
                self.assertNotIn("held_out", first)
                choice.write_text(json.dumps(first))
                last = evaluate_lab.main(path, choice)
                self.assertEqual((last["held_out"]["ml"]["recall"], last["held_out"]["ml"]["fpr"]), (1, 0))
                self.assertEqual(last["held_out"]["rules"]["recall"], 0)  # no logon followed the failures
                with patch.dict(os.environ, RULE_LIMITS='{"U": 3}'), self.assertRaises(SystemExit):
                    evaluate_lab.main(path, choice)
                bad = copy.deepcopy(manifest)
                bad[1]["run"], bad[1]["label"] = bad[0]["run"], bad[0]["label"]  # one run in two splits
                path.write_text(json.dumps(bad))
                with self.assertRaises(ValueError):
                    evaluate_lab.main(path)


if __name__ == "__main__":
    unittest.main()
