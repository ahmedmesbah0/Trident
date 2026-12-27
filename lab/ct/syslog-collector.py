"""blue-soc only. Receives FortiGate and OPNsense syslog on UDP 5514 and forwards parsed events to the local ingest API.

The FortiGate is the real gateway of a shared network, so scope is enforced here, before anything is stored: a record
is kept only when its source or destination is a lab address. Everything else is counted and discarded in memory.
The sender is decided by source address, never by message content. A line that cannot be parsed is quarantined as a
hash and a reason, never as text, because its scope cannot be known. A token bucket caps forwarding at RATE per second."""
import hashlib, hmac, ipaddress, os, socket, ssl, sys, time
sys.path.insert(0, "/opt/trident")
import httpx
from blue.perimeter_live import fortigate, opnsense

SENDERS = {"172.16.1.1": ("FortiGate", fortigate), "10.41.20.1": ("OPNsense", opnsense)}
SCOPE = [ipaddress.ip_network(n) for n in os.getenv("LAB_SCOPE", "10.41.0.0/16,172.16.1.4/32").split(",")]
RATE = float(os.getenv("SYSLOG_RATE", "20"))
BEAT = 30


def in_scope(event):
    # in_scope(): network scope — بيراجع لو عنوان المصدر أو الوجهة ضمن شبكات المعمل
    return any(ip and ipaddress.ip_address(ip) in net for ip in (event["src_ip"], event["dst_ip"]) for net in SCOPE)


def main():
    # main(): syslog intake — بيستقبل سجلات الشبكة وبيوجّه الأحداث لخدمة المراقبة
    secret = os.environ["BLUE_SECRET"].encode()
    cred = {n: (n, hmac.digest(secret, n.encode(), "sha256").hex()[:24]) for n, _ in SENDERS.values()}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
    sock.bind(("10.41.20.20", int(os.getenv("SYSLOG_PORT", "5514"))))
    sock.settimeout(5)
    stats = {n: dict(received=0, stored=0, out_of_scope=0, rejected=0, dropped=0) for n in cred}
    seen = {n: 0 for n in cred}
    tokens, last, beat, report = RATE, time.monotonic(), 0.0, time.monotonic()
    with httpx.Client(base_url=os.getenv("INGEST_URL", "https://10.41.20.20:18042"), trust_env=False, timeout=10,
                      verify=ssl.create_default_context(cafile="/opt/trident/soc.crt")) as client:
        def post(path, name, body):
            # post(): event submission — بيبعت البيانات بحساب المرسل وبيرجّع كود الاستجابة
            try:
                return client.post(path, json=body, auth=cred[name]).status_code
            except httpx.HTTPError:
                return 0

        while True:
            now = time.monotonic()
            if now - beat > BEAT:
                beat = now
                for name, s in stats.items():
                    if s["received"] != seen[name]:  # silence stays silence
                        seen[name] = s["received"]
                        post("/api/v1/heartbeat", name, s)
            if now - report > 300:
                report = now
                print("stats", stats, flush=True)
            try:
                data, (ip, _) = sock.recvfrom(65535)
            except socket.timeout:
                continue
            if ip not in SENDERS:
                continue
            name, parse = SENDERS[ip]
            s = stats[name]
            s["received"] += 1
            tokens = min(RATE, tokens + (now - last) * RATE); last = now
            try:
                event = parse(data.decode("utf-8", "replace").strip())
            except (KeyError, ValueError, IndexError, TypeError) as exc:
                s["rejected"] += 1
                if tokens >= 1:
                    tokens -= 1
                    post("/api/v1/telemetry", name, dict(vendor=name, unparsed=type(exc).__name__,
                                                         bytes=len(data), sha256=hashlib.sha256(data).hexdigest()))
                continue
            if event is None or not in_scope(event):
                s["out_of_scope"] += 1
                continue
            if tokens < 1:
                s["dropped"] += 1
                continue
            tokens -= 1
            code = post("/api/v1/telemetry", name, event)
            s["stored" if code in (200, 201) else "rejected" if code == 422 else "dropped"] += 1


if __name__ == "__main__":
    main()
