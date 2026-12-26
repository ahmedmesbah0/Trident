"""blue-soc only. Receives FortiGate and OPNsense syslog on UDP 5514 and forwards parsed events to the local ingest API.

Sender is decided by source address, never by message content. Unparseable lines are counted and dropped, not stored.
A token bucket caps forwarding at RATE events per second so a log storm cannot flood the SOC."""
import hmac, os, socket, ssl, sys, time
sys.path.insert(0, "/opt/trident")
import httpx
from blue.perimeter_live import fortigate, opnsense

SENDERS = {"172.16.1.1": ("FortiGate", fortigate), "10.41.20.1": ("OPNsense", opnsense)}
RATE = float(os.getenv("SYSLOG_RATE", "20"))
secret = os.environ["BLUE_SECRET"].encode()
cred = {n: (n, hmac.digest(secret, n.encode(), "sha256").hex()[:24]) for n, _ in SENDERS.values()}
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("10.41.20.20", 5514))
stats = dict(received=0, forwarded=0, rejected=0, dropped=0, unknown_sender=0)
tokens, last, report = RATE, time.monotonic(), time.monotonic()
with httpx.Client(verify=ssl.create_default_context(cafile="/opt/trident/soc.crt"), trust_env=False, timeout=10) as client:
    while True:
        data, (ip, _) = sock.recvfrom(65535)
        stats["received"] += 1
        now = time.monotonic()
        tokens = min(RATE, tokens + (now - last) * RATE); last = now
        if now - report > 60:
            print("stats", stats, flush=True); report = now
        if ip not in SENDERS:
            stats["unknown_sender"] += 1; continue
        if tokens < 1:
            stats["dropped"] += 1; continue
        tokens -= 1
        name, parse = SENDERS[ip]
        try:
            event = parse(data.decode("utf-8", "replace").strip())
        except (KeyError, ValueError, IndexError, TypeError):
            stats["rejected"] += 1; continue
        try:
            r = client.post("https://10.41.20.20:18042/api/v1/telemetry", json=event, auth=cred[name])
            stats["forwarded" if r.status_code in (200, 201) else "rejected"] += 1
        except httpx.HTTPError:
            stats["dropped"] += 1
