"""Opt-in web access-log collector (WEB01). Standard library only, so it runs on the web host unchanged.

The web server in front of DVWA writes one line per request. This collector reads those lines, keeps
only the ones that look like an attack against the web application, url-decodes the request so the
analyst and the detection rule see the readable form, and posts them to the Blue telemetry endpoint as
the "Web access" feed. The detection rule re-checks every line itself; this filter only limits volume.

It has no access to the SOC signing secret: it authenticates with the WEB01 feed password alone, and
posts over TLS verified against the SOC certificate authority. Being stdlib-only (urllib, ssl, re) it
can be copied to the web host and run with any python3, with nothing to install.
"""

import argparse
import json
import os
import re
import ssl
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

# Web-application attack signatures, read from the url-decoded request line. Kept in step with the
# server-side rule in blue/correlation.py (WEB_ATTACK); the rule is authoritative, this only cuts volume.
WEB_ATTACK = re.compile(
    r"'\s*or\s|union\s+select|<script|onerror\s*=|\.\./|/etc/passwd|;\s*id\b"
    r"|/vulnerabilities/(?:sqli|xss|exec|csrf|fi|upload)",
    re.I,
)
TRIDENT_UA = "trident-red"

# Combined/Common access-log line: IP ident authuser [time] "METHOD path PROTO" status size ...
LINE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>[^"]*?)\s+(?P<proto>[^"]*)"\s+(?P<status>\d{3})'
    r'(?:\s+\S+)?(?:\s+"[^"]*"\s+"(?P<ua>[^"]*)")?'
)


def parse(line):
    # parse(): one access-log line -> a telemetry row, or None — بيحوّل سطر اللوج لصف تيليمتري أو None
    m = LINE.match(line.strip())
    if not m:
        return None
    try:
        when = datetime.strptime(m["time"], "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None
    request = urllib.parse.unquote(m["method"] + " " + m["path"])
    ua = m["ua"] or ""
    # Keep only attack-looking requests (the rule re-checks) or anything from the lab red tool.
    if not WEB_ATTACK.search(request) and TRIDENT_UA not in ua:
        return None
    return dict(
        vendor="Web access",
        device=os.environ["BLUE_COLLECTOR_ID"],
        raw_log=request + " -> " + m["status"],
        timestamp_utc=when.astimezone(timezone.utc).isoformat(),
        src_ip=m["ip"],
        code=int(m["status"]),
        kind="request",
    )


def post(opener, url, auth_header, row, headers):
    # post(): send one row to the telemetry endpoint — بيبعت الصف للـ API ويتعامل مع الحجر
    body = json.dumps(row).encode("utf-8")
    req = urllib.request.Request(url + "api/v1/telemetry", data=body, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("Authorization", auth_header)
    for k, v in headers.items():
        req.add_header(k, v)
    try:
        with opener.open(req, timeout=10) as resp:
            code = resp.status
    except urllib.error.HTTPError as exc:
        code = exc.code
    if code == 422:
        print(now(), "quarantined", flush=True)
    elif code not in (200, 201):
        print(now(), "unexpected status", code, flush=True)


def now():
    # now(): current UTC timestamp — الوقت الحالي بالتوقيت العالمي
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def follow(path, from_start):
    # follow(): yield appended lines, surviving rotation — بيقرا السطور الجديدة وبيتعامل مع تدوير اللوج
    if path == "-":
        for line in sys.stdin:
            yield line
        yield None
        return
    pos = 0 if from_start else None
    while True:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                if pos is None:
                    fh.seek(0, os.SEEK_END)
                    pos = fh.tell()
                elif pos > os.fstat(fh.fileno()).st_size:
                    pos = 0  # the file was rotated or truncated
                fh.seek(pos)
                while True:
                    line = fh.readline()
                    if not line:
                        break
                    if not line.endswith("\n"):
                        break  # a partial final line: wait for the rest
                    yield line
                    pos = fh.tell()
        except FileNotFoundError:
            pass
        yield None  # a tick: let the caller sleep


def run(args):
    # run(): validate identity then ship attack requests — بيتأكد من الهوية وبعدين يبعت طلبات الهجوم
    import base64

    device = os.environ["BLUE_COLLECTOR_ID"]
    if device != "WEB01":
        raise ValueError("web collector identity must be WEB01")
    if not args.server.startswith("https://") or not args.server.endswith("/"):
        raise ValueError("server must be an https origin ending in /")
    auth_header = "Basic " + base64.b64encode(
        (device + ":" + os.environ["BLUE_COLLECTOR_PASSWORD"]).encode()
    ).decode()
    headers = {}
    if os.getenv("EXERCISE_RUN_ID") and os.getenv("ATTACK_STAGE"):
        headers = {"X-Exercise-Run-ID": os.environ["EXERCISE_RUN_ID"], "X-Attack-Stage": os.environ["ATTACK_STAGE"]}
    ctx = ssl.create_default_context(cafile=os.getenv("BLUE_CA"))
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
    for line in follow(args.access_log, args.from_start):
        if line is None:
            if not args.interval:
                return
            time.sleep(args.interval)
            continue
        row = parse(line)
        if row is not None:
            post(opener, args.server, auth_header, row, headers)


def main(argv=None):
    # main(): command line entry point — مدخل سطر الأوامر
    ap = argparse.ArgumentParser(description="Blue web access-log collector (WEB01)")
    ap.add_argument("--server", required=True, help="https origin of the Blue ingest service, ending in /")
    ap.add_argument("--access-log", required=True, help="path to the web server access log, or - for stdin")
    ap.add_argument("--interval", type=float, default=2.0, help="seconds between reads; 0 = one pass then exit")
    ap.add_argument("--from-start", action="store_true", help="read the whole file, not only new lines")
    run(ap.parse_args(argv))


if __name__ == "__main__":
    main()
