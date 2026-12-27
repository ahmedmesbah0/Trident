"""Strict lab adapters. Raw input remains inside the isolated deployment."""

import ipaddress
import json
import re
import shlex
from datetime import datetime, timezone

from .events import instant, name_entropy


# The FortiGate is a production firewall. Only these fields are ever stored. Serial number, device name, policy,
# session, MAC, interface and message fields are dropped here, before the record leaves the parser.
FORTIGATE_KEEP = (
    "date", "time", "eventtime", "tz", "logid", "type", "subtype", "level", "action", "proto", "service",
    "srcip", "srcport", "dstip", "dstport", "user", "qname", "qtype",
)


def fields(line):
    # fields(): split key=value tokens — بيقسّم السطر لمفتاح وقيمة في ديكشنري
    return dict(t.split("=", 1) for t in shlex.split(line) if "=" in t)


def address(value):
    # address(): normalize ip or None — بيرجّع الـ IP متظبّط أو None لو فاضي
    return str(ipaddress.ip_address(value)) if value else None


def fortigate(line):
    # fortigate(): parse FortiGate syslog — بيفك لوج الفورتي جيت ويسيب الحقول المسموحة بس
    f = fields(re.sub(r"^<\d+>", "", line))
    if not f["devid"]:
        raise ValueError("device")
    if "eventtime" in f:
        raw = f["eventtime"]
        if not raw.isdigit() or len(raw) not in (10, 13, 16, 19):
            raise ValueError("eventtime")
        stamp = datetime.fromtimestamp(int(raw[:10]), timezone.utc).replace(
            microsecond=int(raw[10:16].ljust(6, "0"))
        )
    else:
        stamp = instant(f["date"] + "T" + f["time"] + f["tz"])
    q = f.get("qname", "")
    kind = (
        "dns"
        if q
        else "denied"
        if f.get("action") in ("deny", "block")
        else "connection"
        if f.get("type") == "traffic"
        else "event"
    )
    return dict(
        vendor="FortiGate",
        device="FortiGate",
        code=int(f["logid"]),
        timestamp_utc=stamp.isoformat(),
        raw_log=" ".join(f"{k}={shlex.quote(f[k])}" for k in FORTIGATE_KEEP if k in f),
        user=f.get("user"),
        src_ip=address(f.get("srcip")),
        dst_ip=address(f.get("dstip")),
        kind=kind,
        dns_entropy=name_entropy(q),
        **{
            k: f.get(k)
            for k in (
                "srcport",
                "dstport",
                "proto",
                "action",
                "qname",
                "qtype",
                "logid",
                "type",
                "subtype",
                "level",
                "tz",
            )
        },
    )


def resolver(header, body, line):
    """A query in the log of the firewall's own resolver, Unbound. None for every other line of that program."""
    # resolver(): Unbound DNS query line — بيطلّع استعلام DNS من لوج الريزولفر
    q = re.match(r"\[\d+:\d+\] (?:info|query): (\S+) (\S+) ([A-Z0-9]+) IN$", body.strip())
    if not q or "." not in q[2].rstrip("."):
        return None
    client = ipaddress.ip_address(q[1])
    # Questions the firewall asks for itself say nothing about a lab host.
    if client.is_loopback or str(client) == RESOLVER:
        return None
    name = q[2].rstrip(".").lower()
    return dict(
        vendor="OPNsense",
        device=header[2],
        timestamp_utc=instant(header[1]).isoformat(),
        code=0,
        raw_log=line,
        src_ip=str(client),
        dst_ip=RESOLVER,
        dstport="53",
        qname=name,
        qtype=q[3],
        dns_entropy=name_entropy(name),
        kind="dns",
    )


def neighbour(header, body, line):
    """The firewall kernel saw an IP address answer from another hardware address. None for every other kernel line."""
    # neighbour(): kernel ARP move line — بيمسك في جدول الـ ARP لما عنوان اتنقل لهاردوير تاني
    moved = re.search(r"arp: (\d+\.\d+\.\d+\.\d+) moved from [0-9a-f:]{17} to [0-9a-f:]{17} on ", body)
    if not moved:
        return None
    return dict(
        vendor="OPNsense",
        device=header[2],
        timestamp_utc=instant(header[1]).isoformat(),
        code=0,
        raw_log=line,
        src_ip=address(moved[1]),
        dst_ip=None,
        dns_entropy=0,
        kind="arp",
    )


RESOLVER = "10.41.20.1"  # the lab side of OPNsense


def opnsense(line):
    """One event, or None for a line that is valid but not about a lab host."""
    # opnsense(): route an OPNsense line — بيوزّع سطر الـ OPNsense على البارسر المناسب
    # RFC5424 with explicit time zone. Never infer a missing year.
    header = re.match(
        r"^<\d+>1 (\S+) (\S+) (\S+) \S+ \S+ (?:-|(?:\[[^\]]*\])+)\s+", line
    )
    body = line[header.end() :] if header else line
    device = header[2] if header else "OPNsense"
    if "{" in body:
        e = json.loads(body[body.index("{") :])
        if e["event_type"] not in ("alert", "flow", "dns"):
            raise ValueError("EVE type")
        return dict(
            vendor="OPNsense",
            device=device,
            timestamp_utc=instant(e["timestamp"]).isoformat(),
            src_ip=address(e["src_ip"]),
            dst_ip=address(e["dest_ip"]),
            srcport=e.get("src_port"),
            dstport=e.get("dest_port"),
            proto=e.get("proto"),
            code=int(e.get("alert", {}).get("signature_id", 0)),
            raw_log=line,
            kind="connection" if e["event_type"] == "flow" else "event",
        )
    if header and header[3] == "unbound":
        return resolver(header, body, line)
    if header and header[3] == "kernel":
        return neighbour(header, body, line)
    if not header or header[3] not in ("filterlog", "filter"):
        raise ValueError("need timestamped filterlog")
    v = body.split(",")
    if v[8] not in ("4", "6") or v[6] not in ("pass", "block"):
        raise ValueError("unsupported filterlog")
    # The IPv6 header has fewer fields, so protocol and addresses sit earlier.
    proto, src, dst = (16, 18, 19) if v[8] == "4" else (12, 15, 16)
    ports = v[proto].lower() in ("tcp", "udp") and len(v) > dst + 2  # ICMP puts other data there
    return dict(
        vendor="OPNsense",
        device=device,
        timestamp_utc=instant(header[1]).isoformat(),
        code=int(v[0] or 0),  # a packet dropped for its IP options matches no rule
        raw_log=line,
        action=v[6],
        proto=v[proto].lower(),
        src_ip=address(v[src]),
        dst_ip=address(v[dst]),
        srcport=v[dst + 1] if ports else None,
        dstport=v[dst + 2] if ports else None,
        kind="denied" if v[6] == "block" else "connection",
    )
