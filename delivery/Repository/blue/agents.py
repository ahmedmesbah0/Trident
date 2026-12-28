"""Opt-in synthetic lab collectors. No access to the SOC signing secret."""

import base64
import collections
import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import time
from datetime import datetime, timezone

import httpx

from .perimeter_live import fields, fortigate, opnsense
from .store import now


def audit(line, device):
    # audit(): parse one auditd SYSCALL line — بيفك سطر الـ auditd ويطلّع منه وقت ومستخدم وبروسيس
    f = fields(line.split("\x1d")[0])  # auditd may append a readable copy after this mark
    match = re.search(r"audit\(([\d.]+):", line)
    if not match:
        raise ValueError("invalid audit timestamp")
    stamp = match[1]
    return dict(
        vendor="Linux auditd",
        device=device,
        raw_log=line,
        timestamp_utc=datetime.fromtimestamp(float(stamp), timezone.utc).isoformat(),
        user=f.get("auid"),
        process=f.get("exe"),
        audit_key=f.get("key"),
        kind="process" if f.get("syscall") in ("59", "execve") else "event",
        code=0,
    )


def endpoint(line):
    """Address and port of an auditd SOCKADDR record. None for anything but IPv4."""
    # endpoint(): decode SOCKADDR hex to ip/port — بياخد الـ saddr هيكس ويرجّع IPv4 وبورت بس
    saddr = re.search(r"saddr=([0-9A-Fa-f]+)", line)
    raw = bytes.fromhex(saddr[1]) if saddr and len(saddr[1]) % 2 == 0 else b""
    if len(raw) < 8 or raw[:2] != b"\x02\x00":
        return None
    return str(ipaddress.ip_address(raw[4:8])), int.from_bytes(raw[2:4], "big")


def host_rows(args, device):
    # host_rows(): yield host events per OS — بيجيب أحداث الويندوز أو اللينكس صف صف
    if not args.linux_native:
        if args.no_windows:
            raise ValueError("select a collector")
        for line in subprocess.check_output(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-File",
                "read_events.ps1",
                "-Limit",
                str(args.limit),
                "-Lab",
            ]
        ).splitlines():
            row = json.loads(line)
            row["device"] = device
            row["kind"] = {
                4624: "session",
                4625: "failure",
                4688: "process",
                1: "process",
                3: "connection",
                12: "registry",
                13: "registry",
                19: "wmi",
                20: "wmi",
                21: "wmi",
            }.get(row["code"], "event")
            if row["src_ip"] == "-":
                row["src_ip"] = None
            yield row
        return
    for line in (
        subprocess.check_output(
            [
                "journalctl",
                "-q",
                "-n",
                str(args.limit),
                "-o",
                "json",
                "SYSLOG_FACILITY=4",
                "SYSLOG_FACILITY=10",
                "SYSLOG_FACILITY=3",
            ]
        )
        .decode()
        .splitlines()
    ):
        j = json.loads(line)
        msg = str(j.get("MESSAGE", "")).lower()
        kind = (
            "failure"
            if "failed password" in msg or "authentication failure" in msg
            else "session"
            if "session opened" in msg
            else "event"
        )
        yield dict(
            vendor="Linux auth",
            device=device,
            code=int(j.get("PRIORITY", 0)),
            timestamp_utc=datetime.fromtimestamp(
                int(j["__REALTIME_TIMESTAMP"]) / 1e6, timezone.utc
            ).isoformat(),
            user=j.get("_AUDIT_LOGINUID"),
            process=j.get("_EXE"),
            kind=kind,
            raw_log=line,
        )
    for line in (
        subprocess.check_output(
            ["tail", "-n", str(args.limit), "/var/log/audit/audit.log"]
        )
        .decode()
        .splitlines()
    ):
        if line.startswith("type=SYSCALL "):
            yield audit(line, device)


def send(client, row):
    # send(): POST one row to telemetry — بيبعت الصف للـ API ويتعامل مع الحجر
    if os.getenv("EXERCISE_RUN_ID") and os.getenv("ATTACK_STAGE"):
        client.headers.update(
            {
                "X-Exercise-Run-ID": os.environ["EXERCISE_RUN_ID"],
                "X-Attack-Stage": os.environ["ATTACK_STAGE"],
            }
        )
    result = client.post("/api/v1/telemetry", json=row)
    if result.status_code == 422:
        print(now(), "quarantined", flush=True)
        return
    if result.status_code not in (200, 201):
        result.raise_for_status()


def listen(client, args):
    # listen(): UDP syslog receiver loop — بيستنى الـ syslog على UDP ويفلتر المرسل
    parser = {"FortiGate": fortigate, "OPNsense": opnsense}[args.vendor]
    for addr in (args.bind, args.sender):
        if not any(
            ipaddress.IPv4Address(addr) in ipaddress.ip_network(net)
            for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")
        ):
            raise ValueError("lab IPv4 only")
    drops = collections.Counter()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((args.bind, args.port))
        while True:
            buf, addr = sock.recvfrom(65535)
            try:
                if addr[0] != args.sender:
                    drops["sender"] += 1
                else:
                    try:
                        if len(buf) > 8192:
                            raise ValueError
                        row = parser(buf.decode())
                        if row is None:  # nothing about a lab host
                            continue
                    except (
                        ArithmeticError,
                        ValueError,
                        LookupError,
                        TypeError,
                        OSError,
                    ):
                        drops["malformed"] += 1
                        row = dict(
                            vendor=args.vendor,
                            quarantine=base64.b64encode(buf).decode(),
                        )
                    send(client, row)
                    if "quarantine" not in row:
                        continue
            except httpx.HTTPError:
                drops["delivery"] += 1
            print(now(), args.vendor, dict(drops), flush=True)


def run(args):
    # run(): validate identity then collect — بيتأكد من هوية الكولكتور وبعدين يشغّل الجمع
    device = os.environ["BLUE_COLLECTOR_ID"]
    if args.vendor:
        if args.vendor not in ("FortiGate", "OPNsense") or args.vendor != device:
            raise ValueError("collector vendor mismatch")
    elif socket.gethostname().split(".")[0].upper() != device or device not in (
        "LIN01",
        "LIN02",
        "WS01",
        "DC01",
    ):
        raise ValueError("collector hostname mismatch")
    url = httpx.URL(args.server)
    if url.scheme != "https" or not url.host or url.userinfo or url.path != "/":
        raise ValueError("HTTPS origin required")
    with httpx.Client(
        base_url=url,
        auth=(device, os.environ["BLUE_COLLECTOR_PASSWORD"]),
        verify=ssl.create_default_context(cafile=os.getenv("BLUE_CA")),
        trust_env=False,
        timeout=10,
    ) as client:
        if args.vendor:
            return listen(client, args)
        while True:
            for row in host_rows(args, device):
                send(client, row)
            if not args.interval:
                return
            time.sleep(args.interval)
