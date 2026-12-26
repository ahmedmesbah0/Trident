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
from blue.agents import audit
from blue.correlation import matches
from blue.live import assess
from blue.perimeter_live import fortigate, opnsense
from blue.policy import decide
from blue.response_lab import exercise, verified
from blue.router import Summary, route
from blue.store import Store, now


class Lab(unittest.TestCase):
    def test_parser_time_and_flow(self):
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
            return list(matches([flow, row], {"N": 1, "E": 2}, set()))

        self.assertEqual(check()[0][0], "R-NET-1")
        flow["dst_ip"] = "10.0.0.4"
        self.assertFalse(check())

    def test_real_device_lines(self):
        """The FortiGate line is synthetic. Production lines never enter the repo. OPNsense lines come from the lab VM."""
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

    def test_ingest_quarantine_tags_and_order(self):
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
        data = Summary(
            live_counts=True, count=1, features=[2, 1, 0, 1], technique="unknown"
        )
        for first in ("gemini", "openrouter"):
            calls = []

            def reply(request, calls=calls):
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
        with patch.dict(os.environ, {}, clear=True), TestClient(ingest.app) as client:
            self.assertEqual(
                client.post(
                    "/api/v1/telemetry", auth=("WS01", "unused"), json={}
                ).status_code,
                403,
            )
            self.assertEqual(client.get("/telemetry").status_code, 404)
