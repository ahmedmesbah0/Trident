"""TDR 5.5. No default thresholds or implicit admin classifications."""

import re
from bisect import bisect_left
from datetime import timedelta

from .events import instant

# Web-application attack signatures, read from the request line a web server logs. The collector
# url-decodes the request first, so these match the readable form. Content signatures first, then the
# DVWA vulnerability module paths. A hint for the analyst only; no threshold is inferred from it.
WEB_ATTACK = re.compile(
    r"'\s*or\s|union\s+select|<script|onerror\s*=|\.\./|/etc/passwd|;\s*id\b"
    r"|/vulnerabilities/(?:sqli|xss|exec|csrf|fi|upload)",
    re.I,
)


def matches(rows, limits, admins, new=None):
    """Every rule completion in these rows. With `new`, only those that this record can be part of.

    A match never holds a record later than its last one or of another vendor (the two firewalls count as one), so
    other endings are skipped. A burst then costs one arriving record a pass over the window, not over its square."""
    # matches(): yield every completed rule hit in time order — بيطلّع كل قاعدة اكتملت في الأحداث مرتّبة بالوقت
    timed = sorted(((instant(e["timestamp_utc"]), e) for e in rows), key=lambda p: p[0])
    times = [t for t, _ in timed]
    ordered = [e for _, e in timed]
    first = bisect_left(times, instant(new["timestamp_utc"])) if new else 0
    family = "OPNsense" if new and new["vendor"] == "FortiGate" else new and new["vendor"]
    for i in range(first, len(ordered)):
        t, end = timed[i]
        if family and end["vendor"] != family:
            continue

        def prior(vendor, seconds, same="src_ip", i=i, end=end, t=t):
            # prior(): same-key records just before this one — بيرجّع سجلات نفس المصدر اللي قبل الحدث بالثواني المطلوبة
            return [
                x
                for x in ordered[
                    bisect_left(times, t - timedelta(seconds=seconds)) : bisect_left(times, t)
                ]
                if x["vendor"] == vendor
                and end.get(same)
                and x.get(same) == end[same]
            ]

        if (
            end["vendor"] == "Windows Security"
            and end["code"] == 4624
            and end["user"]
            and limits.get("U", 0) > 0
        ):
            fails = [
                e
                for e in prior("Windows Security", 600)
                if e["code"] == 4625 and e["user"]
            ]
            for last in reversed(fails):
                delta = t - instant(last["timestamp_utc"])
                group = [
                    e
                    for e in prior("Windows Security", 60 + delta.total_seconds())
                    if e["code"] == 4625
                    and e["user"]
                    and 0
                    <= (
                        instant(last["timestamp_utc"]) - instant(e["timestamp_utc"])
                    ).total_seconds()
                    <= 60
                ]
                users = {e["user"].casefold() for e in group}
                if len(users) >= limits["U"] and end["user"].casefold() in users:
                    yield "R-WIN-1", "T1110.003", group + [end]
                    break
        # Kerberoasting: one account asks for RC4 tickets of many services, whose passwords it can then guess offline.
        # Normal clients get AES tickets, and one service at a time.
        weak = lambda e: e["code"] == 4769 and e.get("etype") == "0x17" and e.get("service") and not e["service"].endswith("$")
        if end["vendor"] == "Windows Security" and end["user"] and weak(end) and limits.get("K", 0) > 0:
            group = [e for e in prior("Windows Security", 60, "user") if weak(e)]
            asked = {e["service"].casefold() for e in group}
            if end["service"].casefold() not in asked and len(asked) + 1 >= limits["K"]:
                yield "R-WIN-2", "T1558.003", group + [end]
        # ARP spoofing: two hosts fight for one address. A replaced or moved machine changes the owner once.
        if end["vendor"] == "OPNsense" and end["kind"] == "arp":
            group = [e for e in prior("OPNsense", 60) if e["kind"] == "arp"]
            if group:
                yield "R-NET-2", "T1557.002", group + [end]
        if end["vendor"] == "Linux auditd" and end["user"] not in (
            None,
            "",
            "unset",
            "4294967295",
            "-1",
        ):
            if end["kind"] == "process" and end["process"]:
                changes = [
                    e
                    for e in prior("Linux auditd", 600, "device")
                    if e["user"] == end["user"]
                    and e["audit_key"] in ("cron", "systemd")
                    and e["process"] != end["process"]
                ]
                if changes:
                    yield "R-LIN-1", "T1053.003", [changes[-1], end]
            if end["audit_key"] == "sudoers" or (
                end["audit_key"] == "rootcmd" and admins and end["user"] not in admins
            ):
                yield "R-LIN-2", "T1548.003", [end]
        if (
            end["vendor"] == "OPNsense"
            and end["kind"] == "connection"
            and str(end["dstport"]) == "53"
            and end["dst_ip"]
            and limits.get("N", 0) > 0
            and "E" in limits
        ):
            # The FortiGate or the resolver log of OPNsense can see the names. Each sensor counts alone,
            # so a query that both of them logged is not counted twice.
            groups = {}
            for e in prior("FortiGate", 60) + prior("OPNsense", 60):
                if (
                    e["dst_ip"] == end["dst_ip"]
                    and e.get("qname")
                    and str(e.get("dstport") or "53") == "53"
                    and (e.get("dns_entropy") or 0) > limits["E"]
                ):
                    parts = e["qname"].lower().rstrip(".").split(".", 1)
                    if len(parts) == 2:
                        groups.setdefault((e["vendor"], parts[1]), []).append(e)
            for group in groups.values():
                if len(group) >= limits["N"]:
                    yield "R-NET-1", "T1071.004", group + [end]
        # Web application attack: several attack requests from one address against a web host within two
        # minutes. The access-log feed carries the request line; the one address is what a block removes.
        if (
            end["vendor"] == "Web access"
            and end.get("src_ip")
            and limits.get("W", 0) > 0
            and WEB_ATTACK.search(end["raw_log"] or "")
        ):
            # Access logs have whole seconds, and a scripted attack fits in one, so requests of the same second count.
            group = [
                e
                for e in ordered[bisect_left(times, t - timedelta(seconds=120)) : i]
                if e["vendor"] == "Web access" and e.get("src_ip") == end["src_ip"] and WEB_ATTACK.search(e.get("raw_log") or "")
            ]
            if len(group) + 1 >= limits["W"]:
                yield "R-WEB-1", "T1190", group + [end]
