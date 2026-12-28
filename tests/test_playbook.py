"""Automatic tier, playbooks and the directory driver, all against fakes. Live proof is kept under evidence/live."""

import json
import os
import socket
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from blue import containment, directory, ingest
from blue.correlation import matches
from blue.directory import DISABLED, Directory, items, may_log_on, number, tlv, word
from blue.drivers_live import ADDisableUser
from blue.lab import assets
from blue.perimeter_live import opnsense
from blue.store import Store, now

HOST = next(k for k, a in assets.items() if a["role"] == "client")  # tier 3
SERVER = next(k for k, a in assets.items() if a["role"] == "dc")  # tier 1, protected
IP = assets[HOST]["ip_or_url"]
LIMITS = {"U": 5, "N": 20, "E": 3.5, "W": 3}
TARGETS = {
    "LIN02": dict(asset=HOST, ip=IP, role="linux", criticality_tier=3, can=["block_ip", "isolate_host"]),
    "DC01": dict(asset=SERVER, ip=assets[SERVER]["ip_or_url"], role="dc", criticality_tier=1, can=["disable_user"]),
}


def stamp(seconds):
    # stamp(): timestamp N seconds into the window — بيرجّع وقت بعد N ثانية في النافذة
    return (datetime.now(timezone.utc) - timedelta(seconds=60 - seconds)).isoformat().replace("+00:00", "Z")


def event(i, **more):
    # event(): build a canonical event row — بيبني صف حدث قياسي للتست
    return dict(dict(event_id=f"e{i}", timestamp_utc=stamp(i), src_ip=None, dst_ip=None, user=None, process=None, audit_key=None, code=0), **more)


def case(rule, technique, evidence):
    # case(): wrap evidence in a live case — بيلفّ الأدلة في كيس للاختبار
    return dict(id=rule, rule=rule, technique=technique, state="open", opened=now(), revision=1, title=rule, explanation="why", evidence=evidence)


def tunnel():
    # tunnel(): DNS-tunnel case fixture — بيبني كيس لنفق DNS بتاع الشبكة
    names = [event(i, vendor="OPNsense", device="fw", kind="dns", src_ip=IP, dst_ip="10.0.0.1", dstport="53", qname=f"q{i}.x.test", dns_entropy=4.5) for i in range(20)]
    return case("R-NET-1", "T1071.004", names + [event(21, vendor="OPNsense", device="fw", kind="connection", src_ip=IP, dst_ip="10.0.0.1", dstport="53")])


def sudoers():
    # sudoers(): sudoers-abuse case fixture — بيجهّز حالة إساءة استخدام صلاحيات الإدارة
    return case("R-LIN-2", "T1548.003", [event(1, vendor="Linux auditd", device="LIN02", kind="event", user="1001", audit_key="sudoers")])


def cron():
    # cron(): cron-persistence case fixture — بيجهّز حالة استمرارية عن طريق المهام المجدولة
    base = dict(vendor="Linux auditd", device="LIN02", user="1001")
    return case("R-LIN-1", "T1053.003", [event(1, kind="event", audit_key="cron", process="/a", **base), event(2, kind="process", process="/b", **base)])


def webcase():
    # webcase(): web-attack case fixture — بيبني كيس هجوم ويب من نفس العنوان
    base = dict(vendor="Web access", device="WEB01", kind="request", src_ip=IP, code=200)
    reqs = [
        event(1, raw_log="GET /vulnerabilities/sqli/?id=1' OR '1'='1&Submit=Submit", **base),
        event(2, raw_log="GET /vulnerabilities/xss_r/?name=<script>alert('x')</script>", **base),
        event(3, raw_log="POST /vulnerabilities/exec/ -> 200", **base),
    ]
    return case("R-WEB-1", "T1190", reqs)


def spray():
    # spray(): password-spray case fixture — بيبني كيس رش باسوردات
    base = dict(vendor="Windows Security", device="DC01", src_ip="10.9.9.9")
    bad = [event(i, kind="failure", code=4625, user=f"labuser{i:02d}", **base) for i in range(11, 17)]
    return case("R-WIN-1", "T1110.003", bad + [event(20, kind="session", code=4624, user="labuser16", **base)])


class Fake:
    def __init__(self, target):
        # __init__(): fake driver starts off — بيبدأ الدرايفر المزيّف مقفول
        self.target, self.on, self.calls = target, False, 0

    def precheck(self):
        # precheck(): no-op precheck — بيحاكي الفحص المبدئي من غير أي إجراء
        pass

    def apply(self):
        # apply(): turn on and count the call — بيشغّل البلوك ويعدّ النداء
        self.on, self.calls = True, self.calls + 1

    def readback(self):
        # readback(): report the current state — بيرجّع الحالة الحالية
        return self.on

    def rollback(self):
        # rollback(): turn the block off — بيقفل البلوك ويرجّع صح
        self.on = False
        return True


class Playbook(unittest.TestCase):
    def setUp(self):
        # setUp(): temp db with response targets — بيجهّز داتابيز مؤقتة وأهداف استجابة
        self.db = Store(str(Path(self.enterContext(tempfile.TemporaryDirectory())) / "p.db"))
        auto = dict(hosts=["LIN02"], ttl=30, per_hour=2)
        self.enterContext(patch.dict(os.environ, RESPONSE_TARGETS=json.dumps(TARGETS), AUTO_RESPONSE=json.dumps(auto)))

    def context(self, key):
        # context(): fresh profile lookup for a key — بيرجّع بحث بروفايل طازة للأصل
        return dict(profile=dict(assets[key]), fetched=now(), ms=1)

    def plan(self, *cases):
        # plan(): store cases then plan containment — بيخزّن الكيسات ويطلّع خطة الاحتواء
        with self.db.transaction():
            for c in cases:
                self.db.put("live_cases", c["id"], c, True)
        return {r["intent"]: r for r in containment.plan(self.db, self.context, containment.inventory(), LIMITS, set())}

    def execute(self, row, driver, secret="s"):
        # execute(): run containment with a fake clock — بيشغّل الاحتواء بساعة مزيّفة ويرجّع السجل
        ticks = iter(range(0, 100000, 20))
        containment.run(self.db, row, driver, lambda: (not driver.on, True), self.context, containment.inventory(), secret,
                        sleep=lambda s: None, clock=lambda: next(ticks))
        with self.db.transaction():
            return self.db.get(containment.KIND, row["id"])

    def test_measured_rule_blocks_a_tier_three_host_alone_once(self):
        # test_measured_rule_blocks_a_tier_three_host_alone_once(): auto-block a tier-3 host once — بيتأكد إن القاعدة بتبلك هوست تير-3 لوحده مرة واحدة
        row = self.plan(tunnel())["block_ip"]
        self.assertEqual((row["state"], row["mode"]), ("approved", "automatic"))
        self.assertEqual(self.plan(), {})  # one plan for each case
        driver = Fake(IP)
        done = self.execute(row, driver)
        self.assertEqual((done["state"], done["during"], driver.calls), ("restored", [False, True], 1))
        self.assertIsNone(done["incident"]["approval_id"])
        self.assertIn("automatic policy", done["incident"]["containment_action"])
        self.assertTrue(done["incident"]["exercise_run_id"].startswith("untagged-"))
        self.assertEqual((self.execute(dict(row), driver)["state"], driver.calls), ("refused", 1))

    def test_high_impact_and_unsure_rules_wait_for_a_person(self):
        # test_high_impact_and_unsure_rules_wait_for_a_person(): risky rules wait for approval — بيتأكد إن القواعد الخطيرة أو غير المؤكدة بتستنى موافقة
        rows = self.plan(sudoers())
        self.assertEqual((rows["block_ip"]["state"], rows["isolate_host"]["state"]), ("approved", "approval"))
        rows = self.plan(cron())  # measured precision 0.81; the isolation is still waiting from the case before
        self.assertNotIn("isolate_host", rows)
        with self.db.transaction():
            for r in self.db.all(containment.KIND):
                self.db.put(containment.KIND, r["id"], dict(r, state="restored"), True)
        row = self.plan(dict(cron(), id="again"))["block_ip"]
        self.assertEqual(row["state"], "approval")
        self.assertIn("0.81", row["policy"])

    def test_brakes(self):
        # test_brakes(): config, pause and rate brakes — بيتأكد من فرامل الإعداد والإيقاف والمعدل
        rows = lambda c: self.plan(c)["block_ip"]
        with patch.object(containment, "settings", lambda: dict(hosts=[], ttl=30)):
            self.assertEqual(rows(dict(tunnel(), id="a"))["state"], "approval")
        with self.db.transaction():
            self.db.sql("delete from records where kind=?", containment.KIND)
            self.db.put("switch", "automatic", dict(paused=True))
        self.assertIn("paused", rows(dict(tunnel(), id="b"))["policy"])
        with self.db.transaction():
            self.db.sql("delete from records where kind=?", containment.KIND)
            self.db.put("switch", "automatic", dict(paused=False), True)
            for i in range(2):
                self.db.put(containment.KIND, str(i), dict(id=str(i), mode="automatic", state="restored", target="x", requested_at=now()))
        self.assertIn("last hour", rows(dict(tunnel(), id="c"))["policy"])
        self.assertEqual(self.plan(dict(tunnel(), id="d", opened="2026-01-01T00:00:00Z")), {})  # too old

    def test_edited_evidence_and_protected_hosts_start_nothing(self):
        # test_edited_evidence_and_protected_hosts_start_nothing(): weak or protected starts nothing — بيتأكد إن الأدلة الناقصة أو الهوست المحمي مابيبدأش حاجة
        weak = tunnel()
        weak["evidence"] = weak["evidence"][-5:]
        self.assertEqual(self.plan(weak), {})
        with patch.object(containment, "PROTECTED", {IP}):
            self.assertEqual(self.plan(dict(tunnel(), id="p"))["block_ip"]["state"], "deny")
        row = self.plan(dict(tunnel(), id="q"))["block_ip"]
        with self.db.transaction():
            self.db.put("switch", "automatic", dict(paused=True))
        driver = Fake(IP)
        self.assertEqual((self.execute(row, driver)["state"], driver.calls), ("refused", 0))  # paused between plan and run

    def test_web_attack_block_waits_for_a_person(self):
        # test_web_attack_block_waits_for_a_person(): a web attack proposes block_ip, held for approval — بيتأكد إن هجوم الويب بيقترح بلوك للعنوان ومستنّي موافقة
        rows = self.plan(webcase())
        self.assertEqual(set(rows), {"block_ip"})  # one reversible action, no host isolation
        row = rows["block_ip"]
        self.assertEqual((row["state"], row["intent"], row["technique"], row["ip"]), ("approval", "block_ip", "T1190", IP))

    def test_account_is_disabled_only_with_a_signature(self):
        # test_account_is_disabled_only_with_a_signature(): disable needs a signed approval — بيتأكد إن تعطيل الحساب محتاج توقيع موافقة
        row = self.plan(spray())["disable_user"]
        self.assertEqual((row["state"], row["account"], row["tier"]), ("approval", "labuser16", 1))
        driver = Fake("labuser16")
        self.assertEqual((self.execute(dict(row, state="approved"), driver)["state"], driver.calls), ("refused", 0))
        with self.db.transaction():
            self.db.put(containment.KIND, row["id"], row, True)
            signed = containment.decide(self.db, row["id"], "approve", "approver", "s")
        self.assertEqual((self.execute(dict(signed, account="labuser17"), Fake("labuser17"))["state"]), "refused")
        done = self.execute(signed, driver)
        self.assertEqual((done["state"], driver.calls), ("restored", 1))
        self.assertIn("disable_user labuser16 on ad, approved by approver", done["incident"]["containment_action"])
        other = spray()
        other["evidence"][-1]["user"] = "administrator"
        with self.assertRaises(RuntimeError):
            containment.draft(other, "disable_user", "T1110.003", 30, "analyst", containment.inventory())


class Rules(unittest.TestCase):
    def found(self, rows, **limits):
        # found(): list rule hits with counts — بيرجّع القواعد اللي ضربت وعددها
        return [(rule, technique, len(group)) for rule, technique, group in matches(rows, dict(LIMITS, K=3, **limits), set())]

    def test_kerberoasting(self):
        # test_kerberoasting(): spot RC4 service ticket runs — بيتأكد إنه بيمسك طلبات تذاكر RC4 للخدمات
        ask = lambda i, service, etype="0x17", user="labuser07", **m: event(
            i, vendor="Windows Security", device="DC01", kind="event", code=4769, user=user, src_ip="10.9.9.9", service=service, etype=etype, **m)
        attack = [ask(1, "svc-a"), ask(2, "svc-b"), ask(3, "svc-c")]
        self.assertEqual(self.found(attack), [("R-WIN-2", "T1558.003", 3)])
        self.assertEqual(self.found(attack[:2] + [ask(3, "svc-a"), ask(4, "SVC-B")]), [])  # the same two services again
        self.assertEqual(self.found([ask(i, f"svc-{i}", "0x12") for i in range(5)]), [])  # AES
        self.assertEqual(self.found([ask(i, f"HOST{i}$") for i in range(5)]), [])  # machine accounts
        self.assertEqual(self.found(attack[:2] + [ask(3, "svc-c", user="labuser08")]), [])
        self.assertEqual(self.found(attack[:2] + [ask(75, "svc-c")]), [])
        found = containment.account_of(case("R-WIN-2", "T1558.003", attack))
        self.assertEqual(found, "labuser07")

    def test_web_attack(self):
        # test_web_attack(): several attack requests from one address fire R-WEB-1 — بيتأكد إن كذا طلب هجوم من نفس العنوان بيولّع القاعدة
        web = lambda i, log, ip="203.0.113.7": event(i, vendor="Web access", device="WEB01", kind="request", src_ip=ip, code=200, raw_log=log)
        attack = [
            web(1, "GET /vulnerabilities/sqli/?id=1' OR '1'='1&Submit=Submit"),
            web(2, "GET /vulnerabilities/xss_r/?name=<script>alert('x')</script>"),
            web(3, "POST /vulnerabilities/exec/ -> 200"),
        ]
        self.assertEqual(self.found(attack), [("R-WEB-1", "T1190", 3)])
        self.assertEqual(self.found(attack[:2]), [])  # below the threshold of three
        burst = [dict(e, timestamp_utc=attack[0]["timestamp_utc"]) for e in attack]  # Apache logs whole seconds
        self.assertEqual(self.found(burst), [("R-WEB-1", "T1190", 3)])
        self.assertEqual(self.found(burst[:2]), [])
        self.assertEqual(self.found([web(i, "GET /index.php") for i in range(5)]), [])  # benign browsing
        self.assertEqual(self.found(attack, W=0), [])  # disabled without a limit
        # a second attacker's single request is not folded into the first attacker's count
        other = attack + [web(4, "GET /vulnerabilities/sqli/?id=' OR '1'='1", ip="198.51.100.9")]
        self.assertEqual(self.found(other), [("R-WEB-1", "T1190", 3)])

    def test_web_decision_reaches_grc(self):
        # test_web_decision_reaches_grc(): the decision is queued as detection only — بيتأكد إن القرار بيتبعت من غير ادعاء احتواء
        with tempfile.TemporaryDirectory() as d:
            db = Store(str(Path(d) / "t.db"))
            c = dict(webcase(), state="investigating")
            with db.transaction():
                db.put("tags", "e1", {"X-Exercise-Run-ID": "RUN-1", "X-Attack-Stage": "web"})
                containment.report(db, dict(c, id="other", state="benign"))  # a false alarm stays in Blue
                containment.report(db, c)
                containment.report(db, dict(c, state="resolved"))
                containment.report(db, sudoers())  # only the web rule reports this way
                sent = sorted((o["payload"] for o in db.all("outbox")), key=lambda p: p["revision"])
            self.assertEqual([(p["revision"], p["residual_status"]) for p in sent], [(1, "investigating"), (2, "resolved")])
            self.assertEqual({p["exercise_run_id"] for p in sent}, {"RUN-1"})
            self.assertTrue(all(p["contained_at"] is None and p["containment_action"] == "none" for p in sent))

    def test_web_source_canonical(self):
        # test_web_source_canonical(): the web feed validates as its own source — بيتأكد إن فيد الويب بيتأكّد كمصدر مستقل
        row = dict(vendor="Web access", device="WEB01", kind="request", raw_log="GET /vulnerabilities/sqli/?id=1' OR '1'='1",
                   timestamp_utc="2026-01-01T00:00:00Z", code=200, src_ip="203.0.113.7")
        ev = ingest.canonical(dict(row), "WEB01")
        self.assertEqual((ev["source"], ev["vendor"], ev["src_ip"], ev["kind"]), ("Web access", "Web access", "203.0.113.7", "request"))
        with self.assertRaises(ValueError):
            ingest.canonical(dict(row, device="LIN01"), "WEB01")  # device must match the actor
        with self.assertRaises(ValueError):
            ingest.canonical(dict(row, vendor="Linux auth"), "WEB01")  # vendor not carried by this feed

    def test_address_conflict(self):
        # test_address_conflict(): an ARP move pair flags spoofing — بيتأكد إن نقلة الـ ARP بتتحسب انتحال
        line = lambda second, a, b: opnsense(
            f"<6>1 2026-01-01T00:00:{second:02d}+00:00 OPNsense.internal kernel - - [meta sequenceId=\"9\"] <6>[1234] arp: 10.41.20.42 moved from bc:24:11:00:00:0{a} to bc:24:11:00:00:0{b} on vtnet0")
        rows = [dict(line(s, a, b), event_id=str(s)) for s, a, b in ((1, 1, 2), (9, 2, 1))]
        self.assertEqual((rows[0]["src_ip"], rows[0]["kind"]), ("10.41.20.42", "arp"))
        self.assertEqual(self.found(rows), [("R-NET-2", "T1557.002", 2)])
        self.assertEqual(self.found(rows[:1]), [])  # a replaced machine moves once
        self.assertIsNone(opnsense("<6>1 2026-01-01T00:00:01+00:00 OPNsense.internal kernel - - - vtnet0: link state changed to UP"))

    def test_ticket_fields_are_optional_text(self):
        # test_ticket_fields_are_optional_text(): optional kerberos fields kept as text — بيتأكد إن حقول الكيربروس الاختيارية بتتساب نص
        row = dict(vendor="Windows Security", device="DC01", raw_log="x", kind="event", timestamp_utc="2026-01-01T00:00:00Z", code=4769)
        plain = ingest.canonical(dict(row), "DC01")
        self.assertNotIn("etype", plain)  # older records keep their identity
        self.assertEqual(ingest.canonical(dict(row, service="svc", etype="0x17"), "DC01")["etype"], "0x17")
        with self.assertRaises(ValueError):
            ingest.canonical(dict(row, etype=23), "DC01")


def message(sock):
    # message(): read one length-prefixed LDAP message — بيقرا رسالة واحدة بطول متغيّر من السوكيت
    size = directory.exactly(sock, 2)[1]
    if size > 127:
        size = int.from_bytes(directory.exactly(sock, size - 128), "big")
    return items(directory.exactly(sock, size))


class Server(unittest.TestCase):
    def test_kerberos_answers(self):
        # test_kerberos_answers(): map KDC error codes to a logon verdict — بيتأكد إن أكواد خطأ الـ KDC بتترجم لحكم تسجيل الدخول
        def answer(code):
            # answer(): serve one fake KDC reply — بيردّ برد KDC مزيّف بكود معيّن
            here, there = socket.socketpair()
            self.addCleanup(there.close)

            def serve():
                # serve(): read the AS-REQ and send the coded reply — بيقرا الطلب ويبعت الرد بالكود
                size = int.from_bytes(directory.exactly(there, 4), "big")
                ((tag, _),) = items(directory.exactly(there, size))
                body = tlv(0x7E, tlv(0x30, tlv(0xA0, number(5)), tlv(0xA6, number(code)))) if tag == 0x6A else b""
                there.sendall(len(body).to_bytes(4, "big") + body)

            threading.Thread(target=serve).start()
            with patch.object(socket, "create_connection", lambda *a: here):
                return may_log_on("labuser01", "dc")

        self.assertEqual([answer(c) for c in (25, 18, 6, 68)], [True, False, None, None])
        with patch.object(socket, "create_connection", side_effect=OSError):
            self.assertIsNone(may_log_on("labuser01", "dc"))

    def test_ldap_changes_one_flag(self):
        # test_ldap_changes_one_flag(): disable flips only the disable bit — بيتأكد إن التعطيل بيقلب بت واحد بس
        state = dict(flags=512, admin="0", ops=[])

        def serve(sock):
            # serve(): fake LDAP server for bind, search and modify — سيرفر LDAP مزيّف بيردّ على عمليات الربط والبحث والتعديل
            while True:
                try:
                    (_, ident), (tag, value) = message(sock)
                except OSError:
                    return
                n = tlv(2, ident)
                done = lambda t, code=0: sock.sendall(tlv(0x30, n, tlv(t, number(code, 10), word(""), word(""))))
                if tag == 0x60:
                    done(0x61, 0 if items(value)[2][1] == b"pw" else 49)
                elif tag == 0x63:
                    held = lambda k, v: tlv(0x30, word(k), tlv(0x31, word(str(v))))
                    sock.sendall(tlv(0x30, n, tlv(0x64, word("CN=x"), tlv(0x30, held("userAccountControl", state["flags"]), held("adminCount", state["admin"])))))
                    done(0x65)
                else:
                    changes = [(items(c)[0][1][0], int(items(items(items(c)[1][1])[1][1])[0][1])) for _, c in items(items(value)[1][1])]
                    state["ops"].append(changes)
                    if changes[0] != (1, state["flags"]):
                        done(0x67, 16)
                    else:
                        state["flags"] = changes[1][1]
                        done(0x67)

        def connect(*a):
            # connect(): socketpair wired to the fake server — بيوصّل سوكيت بالسيرفر المزيّف
            here, there = socket.socketpair()
            self.addCleanup(there.close)
            threading.Thread(target=serve, args=(there,), daemon=True).start()
            return here

        class Plain:
            def wrap_socket(self, raw, server_hostname):
                # wrap_socket(): skip TLS in the test — بيعدي الـ TLS ويرجّع السوكيت زي ما هو
                return raw

        ad = Directory.__new__(Directory)
        ad.host, ad.name, ad.root, ad.login, ad.tls = "h", "dc01.trident.lab", "OU=x", ("svc", "pw"), Plain()
        with patch.object(socket, "create_connection", connect):
            driver = ADDisableUser(ad, "labuser16")
            driver.precheck()
            driver.apply()
            self.assertTrue(driver.readback())
            self.assertEqual(state["ops"], [[(1, 512), (0, 514)]])
            with self.assertRaises(RuntimeError):
                ADDisableUser(ad, "labuser16").precheck()
            self.assertTrue(driver.rollback())
            self.assertEqual(state["flags"], 512)
            driver.before = 66048  # someone changed the account meanwhile
            with self.assertRaises(RuntimeError):
                driver.apply()
            state["admin"] = "1"
            with self.assertRaises(RuntimeError):
                driver.readback()
            state["admin"], ad.login = "0", ("svc", "wrong")
            with self.assertRaises(RuntimeError):
                driver.readback()
        self.assertEqual(DISABLED, 2)
        for name in ("administrator", "labuser21", "labuser01)(cn=*"):
            with self.assertRaises(ValueError):
                ADDisableUser(ad, name)


class WebCollector(unittest.TestCase):
    def setUp(self):
        # setUp(): give the collector its WEB01 identity — بيدّي الكولكتر هويته WEB01
        self.enterContext(patch.dict(os.environ, {"BLUE_COLLECTOR_ID": "WEB01"}))

    def test_parse_keeps_attacks_and_decodes(self):
        # test_parse_keeps_attacks_and_decodes(): decode the request, keep attacks, drop noise — بيفك الترميز ويسيب الهجمات ويرمي العادي
        from blue import webcollector

        attack = ('203.0.113.7 - - [01/Jan/2026:00:00:01 +0000] "GET '
                  '/vulnerabilities/sqli/?id=1%27%20OR%20%271%27%3D%271&Submit=Submit HTTP/1.1" '
                  '200 512 "-" "trident-red/0.1 (CNC418 lab)"')
        row = webcollector.parse(attack)
        self.assertEqual((row["vendor"], row["device"], row["src_ip"], row["code"]), ("Web access", "WEB01", "203.0.113.7", 200))
        self.assertIn("' OR '1'='1", row["raw_log"])  # url-decoded for the analyst and the rule
        self.assertIn("/vulnerabilities/sqli/", row["raw_log"])
        benign = '203.0.113.7 - - [01/Jan/2026:00:00:02 +0000] "GET /index.php HTTP/1.1" 200 10 "-" "Mozilla/5.0"'
        self.assertIsNone(webcollector.parse(benign))  # not an attack and not the lab red tool
        self.assertIsNone(webcollector.parse("not an access-log line"))


if __name__ == "__main__":
    unittest.main()
