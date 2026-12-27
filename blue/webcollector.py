"""Opt-in web access-log collector (WEB01). No access to the SOC signing secret.

The web server in front of DVWA writes one line per request. This collector reads those lines, keeps
only the ones that look like an attack against the web application, url-decodes the request so the
analyst and the detection rule see the readable form, and posts them to the Blue telemetry endpoint as
the "Web access" feed. The detection rule re-checks every line itself; this filter only limits volume.
"""

import argparse
import os
import re
import ssl
import time
import urllib.parse
from datetime import datetime, timezone

import httpx

from .correlation import WEB_ATTACK
from .store import now

# Combined/Common access-log line: IP ident authuser [time] "METHOD path PROTO" status size ...
LINE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>[^"]*?)\s+(?P<proto>[^"]*)"\s+(?P<status>\d{3})'
    r'(?:\s+\S+)?(?:\s+"[^"]*"\s+"(?P<ua>[^"]*)")?'
)
TRIDENT_UA = "trident-red"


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
    device = os.environ["BLUE_COLLECTOR_ID"]
    return dict(
        vendor="Web access",
        device=device,
        raw_log=request + " -> " + m["status"],
        timestamp_utc=when.astimezone(timezone.utc).isoformat(),
        src_ip=m["ip"],
        code=int(m["status"]),
        kind="request",
    )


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


def follow(path, from_start):
    # follow(): yield appended lines, surviving rotation — بيقرا السطور الجديدة وبيتعامل مع تدوير اللوج
    pos = 0 if from_start else None
    while True:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                if pos is None:
                    fh.seek(0, os.SEEK_END)
                    pos = fh.tell()
                elif pos > os.fstat(fh.fileno()).st_size:
                    pos = 0  # the file was rotated/truncated
                fh.seek(pos)
                for line in fh:
                    if line.endswith("\n"):
                        yield line
                        pos = fh.tell()
        except FileNotFoundError:
            pass
        yield None  # a tick: let the caller sleep


def run(args):
    # run(): validate identity then ship attack requests — بيتأكد من الهوية وبعدين يبعت طلبات الهجوم
    device = os.environ["BLUE_COLLECTOR_ID"]
    if device != "WEB01":
        raise ValueError("web collector identity must be WEB01")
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
        for line in follow(args.access_log, args.from_start):
            if line is None:
                if not args.interval:
                    return
                time.sleep(args.interval)
                continue
            row = parse(line)
            if row is not None:
                try:
                    send(client, row)
                except httpx.HTTPError as exc:
                    print(now(), "delivery", type(exc).__name__, flush=True)


def main(argv=None):
    # main(): command line entry point — مدخل سطر الأوامر
    ap = argparse.ArgumentParser(description="Blue web access-log collector (WEB01)")
    ap.add_argument("--server", required=True, help="https origin of the Blue ingest service")
    ap.add_argument("--access-log", required=True, help="path to the web server access log")
    ap.add_argument("--interval", type=float, default=2.0, help="seconds between reads; 0 = one pass")
    ap.add_argument("--from-start", action="store_true", help="read the whole file, not only new lines")
    run(ap.parse_args(argv))


if __name__ == "__main__":
    main()
