"""Default local redaction or explicit synthetic-lab HTTPS collection."""

import argparse
import hashlib
import hmac
import ipaddress
import json
import re
import shlex
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

from blue.events import entropy


def record(source, stamp, serial, code, kind="event", dns=0):
    # record(): build one Observation — بيعمل سجل حدث واحد ببصمة ثابتة
    from blue.telemetry import Observation

    fingerprint = hashlib.sha256(f"{source}|{stamp}|{serial}".encode()).hexdigest()
    return Observation(
        source=source,
        timestamp_utc=stamp,
        code=int(code),
        kind=kind,
        fingerprint=fingerprint,
        dns_entropy=dns,
    ).model_dump()


def windows(limit):
    # windows(): read Windows events — بيقرا أحداث ويندوز من سكربت جمع الأحداث
    output = subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-File",
            "read_events.ps1",
            "-Limit",
            str(limit),
        ],
        stdout=subprocess.PIPE,
        check=True,
    )
    for line in output.stdout.splitlines():
        r = json.loads(line)
        kind = (
            {
                4624: "session",
                4625: "failure",
                1: "process",
                13: "registry",
                19: "wmi",
            }.get(r["code"], "event")
            if r["source"] in ("Windows Security", "Sysmon")
            else "event"
        )
        yield record(r["source"], r["timestamp"], r["serial"], r["code"], kind)


def linux(limit):
    # linux(): read journald — بيقرا سجلات النظام على لينكس
    output = subprocess.run(
        [
            "wsl.exe",
            "-d",
            "Ubuntu-26.04",
            "--exec",
            "journalctl",
            "-q",
            "-n",
            str(limit),
            "-o",
            "json",
            "--output-fields=PRIORITY,MESSAGE",
            "SYSLOG_FACILITY=4",
            "SYSLOG_FACILITY=10",
        ],
        stdout=subprocess.PIPE,
        check=True,
    )
    for line in output.stdout.splitlines():
        r = json.loads(line)
        msg = str(r.get("MESSAGE", "")).lower()
        kind = (
            "failure"
            if any(
                t in msg
                for t in ("authentication failure", "failed password", "invalid user")
            )
            else "session"
            if "session opened" in msg or "accepted publickey" in msg
            else "event"
        )
        stamp = datetime.fromtimestamp(
            int(r["__REALTIME_TIMESTAMP"]) / 1e6, timezone.utc
        ).isoformat()
        yield record("Ubuntu auth", stamp, r["__CURSOR"], r.get("PRIORITY", 0), kind)


def firewall(vendor, line, stamp):
    # firewall(): parse a vendor line — بيفهم سطر الفايروول (FortiGate/Cisco) ويطلّع سجل
    # Accept native FortiGate key=value and Cisco ASA message codes at receipt time.
    if vendor == "FortiGate":
        fields = dict(
            t.split("=", 1)
            for t in shlex.split(re.sub(r"^<\d+>", "", line))
            if "=" in t
        )
        if "logid" not in fields or "devid" not in fields:
            raise ValueError
        dns = fields.get("qname", "")
        kind = (
            "dns"
            if dns
            else "denied"
            if fields.get("action") in ("deny", "block")
            else "connection"
            if fields.get("type") == "traffic"
            else "event"
        )
        code = int(fields["logid"])
        return record(vendor, stamp, code, code, kind, entropy(dns))
    if vendor != "Cisco":
        raise ValueError
    match = re.search(r"%ASA-\d-(\d{6}):", line)
    if not match:
        raise ValueError
    code = int(match[1])
    return record(
        vendor,
        stamp,
        code,
        code,
        "denied"
        if code in (106023, 106100) and "denied" in line.lower()
        else "connection"
        if code in (302013, 302015)
        else "event",
    )


def submit(client, rows):
    # submit(): post rows — بيبعت الصفوف للسيرفر
    if not rows:
        return
    r = client.post("/api/v1/telemetry", json=rows).raise_for_status()
    print(rows[0]["source"], r.json(), flush=True)


def listen(client, args):
    # listen(): UDP syslog loop — بيستنى داتاجرامات من مصدر واحد ويعالجها
    bind = ipaddress.IPv4Address(args.bind)
    sender = ipaddress.IPv4Address(args.sender)
    lab = [
        ipaddress.ip_network(n)
        for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")
    ]
    if not all(any(addr in n for n in lab) for addr in [bind, sender]):
        raise ValueError("Use a specific lab address")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((str(bind), args.port))
        while True:
            buf, addr = sock.recvfrom(65535)
            if addr[0] != str(sender) or len(buf) > 8192:
                continue
            try:
                r = firewall(
                    args.vendor, buf.decode(), datetime.now(timezone.utc).isoformat()
                )
            except ValueError:
                print("Dropped malformed datagram", file=sys.stderr)
                continue
            submit(client, [r])


def main():
    # main(): CLI entry — بيقرا الخيارات ويشغّل الكوللكتور المناسب
    p = argparse.ArgumentParser()
    p.add_argument("--limit", type=int, default=50)
    p.add_argument("--interval", type=int, default=0)
    p.add_argument("--vendor", choices=["FortiGate", "Cisco", "OPNsense"])
    p.add_argument("--bind")
    p.add_argument("--sender")
    p.add_argument("--port", type=int, default=5514)
    p.add_argument("--server")
    p.add_argument("--linux-native", action="store_true")
    p.add_argument("--no-windows", action="store_true")
    args = p.parse_args()
    if not 1 <= args.limit <= 500 or args.interval and args.interval < 10:
        p.error("limit 1-500, interval 0 or >=10")
    if args.vendor and not (args.bind and args.sender):
        p.error("Specify --bind and --sender")
    if args.server:
        from blue.agents import run

        return run(args)
    if args.vendor == "OPNsense" or args.linux_native or args.no_windows:
        p.error("Lab collectors require --server")
    key = dict(
        l.split("=", 1) for l in Path(".env").read_text().splitlines() if "=" in l
    )["BLUE_SECRET"]
    password = hmac.digest(key.encode(), b"collector", "sha256").hex()[:24]
    with httpx.Client(
        base_url="http://127.0.0.1:18041",
        auth=("collector", password),
        trust_env=False,
        timeout=20,
    ) as client:
        if args.vendor:
            return listen(client, args)
        while True:
            for fn in [windows, linux]:
                try:
                    rows = list(fn(args.limit))
                    for source in sorted({r["source"] for r in rows}):
                        submit(client, [r for r in rows if r["source"] == source])
                    if not rows:
                        print(fn.__name__, "no accessible records")
                except (
                    ValueError,
                    KeyError,
                    subprocess.SubprocessError,
                    OSError,
                    httpx.HTTPError,
                ) as exc:
                    print(fn.__name__, type(exc).__name__, file=sys.stderr)
                    if not args.interval:
                        raise SystemExit(1) from None
            if not args.interval:
                return
            time.sleep(args.interval)


if __name__ == "__main__":
    main()
