"""Local regression checks only. Never use as appliance evidence."""

import json
import hmac
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import httpx
from fastapi import HTTPException
from fastapi.testclient import TestClient

from blue import ingest
from blue.agents import audit, endpoint
from blue.correlation import matches
from blue.live import assess
from blue.perimeter_live import fortigate, opnsense
from blue.policy import decide
from blue.response_lab import exercise, verified
from blue.router import Summary, route
from blue.store import Store, now


class Lab(unittest.TestCase):
    def test_parser_time_and_flow(self):
        # test_parser_time_and_flow(): parse timestamps and match a flow — بيتأكد من تحليل الأوقات ومطابقة الفلو بين الأجهزة
        row = fortigate(
            'devid=f logid=42 date=2026-01-01 time=02:00:00 tz="+0200" srcip=10.0.0.2 dstip=10.0.0.3 qname=abcdef.example'
        )
        self.assertEqual(row["timestamp_utc"], "2026-01-01T00:00:00+00:00")
        self.assertEqual(
            fortigate("devid=f logid=3 eventtime=1767225600000000000")["timestamp_utc"],
            row["timestamp_utc"],
        )
        with self.assertRaises(ValueError):
            fortigate("devid=f logid=3 eventtime=oops")
        flow = opnsense(
            "<134>1 2026-01-01T00:00:01Z fw filterlog - - - 1,,,1,em0,match,pass,in,4,0x0,,64,1,0,none,17,udp,58,10.0.0.2,10.0.0.3,50000,53,38"
        )
        self.assertEqual(
            opnsense(
                '{"timestamp":"2026-01-01T00:00:00Z","event_type":"alert","src_ip":"10.0.0.2","dest_ip":"10.0.0.3","alert":{"signature_id":42}}'
            )["code"],
            42,
        )

        def check():
            # check(): run the correlation over the two rows — بيشغّل الربط على الصفين ويرجّع النتيجة
            return list(matches([flow, row], {"N": 1, "E": 2}, set()))

        self.assertEqual(check()[0][0], "R-NET-1")
        flow["dst_ip"] = "10.0.0.4"
        self.assertFalse(check())

    def test_real_device_lines(self):
        """The FortiGate line is synthetic. Production lines never enter the repo. OPNsense lines come from the lab VM."""
        # test_real_device_lines(): parse real device lines and drop secrets — بيتأكد من تحليل سطور الأجهزة وإخفاء الأسرار
        f = fortigate('<190>date=2026-01-01 time=02:00:00 devname="SECRET-name" devid="SECRET-serial" eventtime=1767225600000000000 tz="+0200" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="SECRET-vdom" srcip=10.41.20.1 srcname="SECRET-host" srcmac="SECRET-mac" srcintf="SECRET-if" dstip=192.0.2.10 srcport=123 dstport=123 proto=17 policyid=99 policyname="SECRET-policy" poluuid="SECRET-uuid" sessionid=99 action="accept" service="NTP" msg="SECRET message"')
        self.assertNotIn("SECRET", json.dumps(f))
        self.assertNotIn("policyid", json.dumps(f))
        self.assertEqual(f["device"], "FortiGate")
        o = opnsense('<134>1 2026-12-26T00:00:43+00:00 OPNsense.internal filterlog 48232 - [meta sequenceId="145"] 82,,,460cb4d8-c293-4cef-b163-8a1aaf9a124c,vtnet0,match,block,in,4,0x0,,64,59137,0,DF,6,tcp,60,10.41.20.41,10.41.20.1,46690,53,0,S,278827435,,64240,,mss;sackOK;TS;nop;wscale')
        self.assertEqual((f["src_ip"], f["dstport"], f["timestamp_utc"][:19]), ("10.41.20.1", "123", "2026-01-01T00:00:00"))
        self.assertEqual((o["src_ip"], o["dst_ip"], o["dstport"], o["kind"]), ("10.41.20.41", "10.41.20.1", "53", "denied"))
        icmp = opnsense(
            '<134>1 2026-12-26T00:39:25+00:00 OPNsense.internal filterlog 1 - - 82,,,x,vtnet0,match,pass,in,4,0x0,,64,30864,0,DF,1,icmp,84,10.41.20.41,10.41.20.1,datalength=64'
        )
        self.assertEqual((icmp["srcport"], icmp["dstport"]), (None, None))
        for parse, line in ((fortigate, "<190>date=2026-12-26 garbage"), (opnsense, "<134>1 broken")):
            with self.assertRaises((ValueError, KeyError)):
                parse(line)

    def test_linux_order(self):
        # test_linux_order(): Linux rules need the right order — بيتأكد إن قواعد اللينكس محتاجة الترتيب الصح
        change = audit(
            'type=SYSCALL msg=audit(1767225600.100:1): syscall=2 auid=1001 exe="edit" key="cron"',
            "LIN01",
        )
        proc = audit(
            'type=SYSCALL msg=audit(1767225601.100:2): syscall=59 auid=1001 exe="job" key="rootcmd"',
            "LIN01",
        )
        check = lambda: [r for r, _, _ in matches([proc, change], {}, {"1000"})]
        self.assertEqual(check(), ["R-LIN-1", "R-LIN-2"])
        proc["user"] = "1000"
        self.assertFalse(check())

    def test_one_case_per_attack(self):
        """A cron change followed by many root commands is one case, not one per command."""
        # test_one_case_per_attack(): one case per attack, not per command — بيتأكد إن الهجمة كيس واحد مش كيس لكل أمر
        from blue.lab_detection import KEEP, detect

        def row(i, key, exe, user="1001", device="LIN02", at=0):
            # row(): build one enriched auditd event — بيبني حدث auditd واحد للتست
            e = audit(f'type=SYSCALL msg=audit({1767225600 + at + i}.100:{i}): syscall={2 if key == "cron" else 59} auid={user} exe="{exe}" key="{key}"', device)
            stamp = e["timestamp_utc"].replace("+00:00", "Z")
            return dict(e, timestamp_utc=stamp, event_id=f"{device}-{user}-{at + i}", fingerprint=f"{at + i:064}", source=e["vendor"], src_ip=None, criticality_tier=3, dns_entropy=0)

        with tempfile.TemporaryDirectory() as d:
            db = Store(d + "/lab.db")

            def feed(rows):
                # feed(): ingest rows then return the matching cases — بيدخّل الصفوف ويرجّع الكيسات بتاعة اللينكس
                for r in rows:
                    with db.transaction():
                        db.put("events", r["event_id"], r)
                        detect(db, r)
                with db.transaction():
                    return [c for c in db.all("live_cases") if c.get("rule") == "R-LIN-1"]

            attack = [row(0, "cron", "tee")] + [row(i, "rootcmd", f"cmd{i}") for i in range(1, 30)]
            (case,) = feed(attack)
            self.assertEqual((len(case["evidence"]), case["metrics"]["events"]), (KEEP, KEEP))
            self.assertEqual(case["evidence"][0]["audit_key"], "cron")
            other = [row(0, "cron", "tee", user="1002", at=40), row(1, "rootcmd", "id", user="1002", at=40)]
            self.assertEqual(len(feed(other)), 2)
            with db.transaction():
                db.put("live_cases", case["id"], dict(case, state="resolved"), True)
            self.assertEqual(len(feed([row(0, "rootcmd", "again", at=50)])), 3)

    def test_auditd_enriched_and_ipv6(self):
        # test_auditd_enriched_and_ipv6(): auditd enrichment and IPv6 flows — بيراجع إثراء سجلات التدقيق وتحليل تدفقات الإصدار السادس
        line = 'type=SYSCALL msg=audit(1767225600.100:1): syscall=2 auid=1001 exe="edit" key="cron"\x1dARCH=x86_64 AUID="labuser01"'
        self.assertEqual(audit(line, "LIN02")["audit_key"], "cron")
        head = "<134>1 2026-01-01T00:00:01Z fw filterlog - - - 82,,,x,vtnet0,match,block,in,6,0x00,0x00000,255,"
        udp = opnsense(head + "udp,17,58,fe80::1,ff02::fb,5353,5353,38")
        self.assertEqual((udp["proto"], udp["src_ip"], udp["dst_ip"], udp["dstport"], udp["kind"]), ("udp", "fe80::1", "ff02::fb", "5353", "denied"))
        option = opnsense(head.replace("82,,,x,vtnet0,match", ",,,0,vtnet0,ip-option") + "icmp,1,36,::,ff02::16,truncated-ip6=36")
        self.assertEqual((option["code"], option["src_ip"], option["dst_ip"], option["kind"]), (0, "::", "ff02::16", "denied"))
        self.assertIsNone(opnsense(head + "ICMPv6,58,16,fe80::1,ff02::2,")["dstport"])

    def test_technique_hint(self):
        # test_technique_hint(): map events to ATT&CK hints — بيتأكد إن الأحداث بتدّي تلميح التقنية الصح
        base = dict(raw_log="x", kind="event", timestamp_utc="2026-01-01T00:00:00Z", code=0)
        hint = lambda actor, **k: ingest.canonical(dict(base, device=actor, **k), actor)["mitre_hint"]
        self.assertEqual(hint("LIN02", vendor="Linux auditd", audit_key="cron"), "T1053.003")
        self.assertEqual(hint("WS01", vendor="Sysmon", code=20), "T1546.003")
        self.assertIsNone(hint("LIN02", vendor="Linux auditd", audit_key="rootcmd"))

    def test_audit_destination_address(self):
        # test_audit_destination_address(): decode SOCKADDR to ip and port — بيتأكد إن SOCKADDR بيتفكّ لعنوان وبورت
        self.assertEqual(endpoint("type=SOCKADDR msg=audit(1.0:1): saddr=020001BBCB00710A0000000000000000"), ("203.0.113.10", 443))
        for other in ("saddr=0A0001BB0000000000", "saddr=0200", "saddr=020", "nothing"):
            self.assertIsNone(endpoint(other))

    def test_ingest_quarantine_tags_and_order(self):
        # test_ingest_quarantine_tags_and_order(): ingest order, tags and quarantine — بيتأكد من ترتيب الإدخال والتاجات والحجر
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        db = Store(str(Path(tmp) / "lab.db"))
        self.enterContext(patch.object(ingest, "db", db))
        self.enterContext(
            patch.dict(
                os.environ,
                dict(
                    SYNTHETIC_LAB="yes",
                    BLUE_SECRET="unit",
                    RULE_LIMITS='{"U":2}',
                    ASSET_MAP="{}",
                ),
            )
        )
        client = self.enterContext(TestClient(ingest.app))
        auth = ("DC01", hmac.digest(b"unit", b"DC01", "sha256").hex()[:24])
        tags = {"X-Exercise-Run-ID": "one", "X-Attack-Stage": "demo"}

        def send(t, user, code):
            # send(): post one telemetry event with tags — بيبعت حدث تيليمتري واحد بالتاجات
            return client.post(
                "/api/v1/telemetry",
                auth=auth,
                headers=tags,
                json=dict(
                    vendor="Windows Security",
                    device="DC01",
                    src_ip="10.0.0.1",
                    timestamp_utc="2026-01-01T" + t + "Z",
                    user=user,
                    code=code,
                    raw_log=t,
                    kind="failure" if code == 4625 else "session",
                ),
            )

        self.assertEqual(send("bad", "a", 4624).status_code, 422)
        self.assertEqual(send("00:00:03", "a", 4624).status_code, 201)
        self.assertEqual(send("00:00:01", "a", 4625).status_code, 201)
        self.assertEqual(send("00:00:02", "b", 4625).status_code, 201)
        self.assertEqual(send("00:00:02", "b", 4625).status_code, 200)
        tags["X-Exercise-Run-ID"] = "two"
        self.assertEqual(send("00:00:02", "b", 4625).status_code, 409)
        with db.transaction():
            self.assertEqual(len(db.all("quarantine")), 1)
            self.assertEqual(len(db.all("tags")), 3)
            rows = db.all("events")
            for e in rows:
                self.assertNotIn("tags", e)
                self.assertTrue(e["profile_stale"])
            before = assess("Windows Security", rows, [])
            for e in rows:
                db.put("tags", e["event_id"], tags, True)
            self.assertEqual(before, assess("Windows Security", db.all("events"), []))
            self.assertEqual(db.all("live_cases")[0]["rule"], "R-WIN-1")
            success = next(e for e in rows if e["code"] == 4624)
            for t in ("00:00:00", "00:10:03"):
                success["timestamp_utc"] = "2026-01-01T" + t + "Z"
                self.assertFalse(list(matches(rows, {"U": 2}, set())))

    def test_protected_and_thresholds(self):
        # test_protected_and_thresholds(): protected roles denied, tiers gated — بيتأكد إن الأدوار المحمية بتترفض والتيرات متحكوم فيها
        for role in (
            "dc",
            "opnsense",
            "proxmox",
            "management",
            "gateway",
            "grc",
            "siem",
            "fortigate",
        ):
            factory = Mock()
            self.assertEqual(
                exercise(
                    None,
                    {"target": "x"},
                    {"x": {"role": role}},
                    0.8,
                    factory,
                    None,
                    None,
                ),
                "deny",
            )
            factory.assert_not_called()
        for tier in range(1, 5):
            p = dict(asset_id="x", role="linux", criticality_tier=tier)
            for score in (0.79, 0.8, 0.81):
                alert = dict(
                    target="x",
                    driver="fortigate",
                    action="restrict",
                    visible=True,
                    brief={"supported": True},
                    uncertain=False,
                    rule=True,
                    confidence=score,
                    context=dict(profile=p, fetched=now()),
                )
                self.assertEqual(
                    decide(alert, 0.8, inventory={"x": p})[0],
                    "hold" if score < 0.8 else "approval" if tier <= 2 else "auto",
                )
                alert["uncertain"] = True
                self.assertEqual(decide(alert, 0.8, inventory={"x": p})[0], "hold")
        self.assertFalse(verified("block_ip", False, False))
        self.assertFalse(verified("isolate_host", None, False))

    def test_provider_order(self):
        # test_provider_order(): fail over to the other provider — بيتأكد إن النظام بيعدّي للمزوّد التاني لما الأول يقع
        data = Summary(count=1, features=[2, 1, 0, 1], technique="unknown")
        for first in ("gemini", "openrouter"):
            calls = []

            def reply(request, calls=calls):
                # reply(): first call 429 then a cited answer — بيرجّع 429 أول مرة وبعدها رد فيه مرجعية
                calls.append(request.url.host)
                if len(calls) == 1:
                    return httpx.Response(429)
                return httpx.Response(
                    200,
                    json=dict(
                        choices=[dict(message=dict(content="Review [E1]"))],
                        usage=dict(prompt_tokens=55, completion_tokens=7),
                    ),
                )

            with (
                patch.dict(
                    os.environ,
                    dict(
                        AI_PROVIDER=first,
                        OPENROUTER_API_KEY="unit",
                        GEMINI_API_KEY="unit",
                        GEMINI_MODEL="unit",
                    ),
                ),
                httpx.Client(transport=httpx.MockTransport(reply)) as client,
            ):
                self.assertNotEqual(route(data, client)["provider"], first)
                self.assertEqual(len(set(calls)), 2)
        with patch.dict(os.environ, {}, clear=True), self.assertRaises(HTTPException):
            route(data, None)

    def test_unverified_response_rolls_back(self):
        # test_unverified_response_rolls_back(): unproven response rolls back — بيتأكد إن الرد غير المثبت بيترجّع
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        db = Store(str(Path(tmp) / "lab.db"))
        p = dict(
            asset_id="x",
            role="linux",
            criticality_tier=4,
            driver="fortigate",
            binding="10.0.0.2",
            ip_or_url="10.0.0.2",
        )
        for failure in ("timeout", "readback", "probe", "rollback"):
            alert = dict(
                id_alert=failure,
                target="x",
                driver="fortigate",
                action="restrict",
                visible=True,
                brief={"supported": True},
                uncertain=False,
                rule=True,
                confidence=0.9,
                context=dict(profile=p, fetched=now()),
            )
            adapter = Mock(intent="block_ip", target=p["binding"])
            adapter.readback.return_value = failure != "readback"
            adapter.rollback.return_value = failure != "rollback"
            if failure == "timeout":
                adapter.apply.side_effect = TimeoutError
            probe = Mock(
                side_effect=[(True, True), (False, failure != "probe"), (True, True)]
            )
            if failure == "timeout":
                probe.side_effect = [(True, True), (True, True)]
            factory = Mock(return_value=adapter)
            args = db, alert, {"x": p}, 0.8, factory, probe, None
            self.assertEqual(
                exercise(*args),
                "reconcile" if failure == "rollback" else "unverified-restored",
            )
            adapter.rollback.assert_called_once()
            self.assertEqual(exercise(*args), "replay")
            factory.assert_called_once()

    def test_adr5_default_closed(self):
        # test_adr5_default_closed(): system is closed by default without config — بيتأكد إن النظام مقفول افتراضيًا من غير إعدادات
        with patch.dict(os.environ, {}, clear=True), TestClient(ingest.app) as client:
            self.assertEqual(
                client.post(
                    "/api/v1/telemetry", auth=("WS01", "unused"), json={}
                ).status_code,
                403,
            )
            self.assertEqual(client.get("/telemetry").status_code, 404)
