"""LIN01 (names) and LIN02 (audit), as root. Runs the steps of a plan at their planned second, and does nothing else.

Harmless and harmful runs go through this same code, so only the steps differ. Standard library only.
stdin: {"start": epoch of minute 0, "server": resolver, "runs": [{"run", "minute", "steps": [[second, what, text], ...]}]}
what: dns = ask the resolver for the name in text. Any other value is a user, and text is a shell line run as that user over SSH.
stdout: one line per step with the real time, so a step that slipped into another minute can be found later."""
import base64
import json
import secrets
import socket
import subprocess
import sys
import threading
import time

KEY = "/root/.dataset"
SSH = ["ssh", "-i", KEY, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]
lock = threading.Lock()


def ask(server, name):
    """One query from a fresh source port, so the firewall sees a flow for each. Returns the response code."""
    # ask(): DNS query — بيبعت استعلام للاسم المطلوب لخادم الأسماء
    ident = secrets.token_bytes(2)
    query = ident + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    query += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0\0\x01\0\x01"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        s.connect((server, 53))
        s.send(query)
        reply = s.recv(512)
    return reply[3] & 15 if reply[:2] == ident else -1


def step(plan, run, what, text):
    # step(): step timing — بينفّذ خطوة من الخطة وبيسجّل توقيتها الفعلي
    at = time.time()
    try:
        code = ask(plan["server"], text) if what == "dns" else subprocess.run(
            SSH + [what + "@" + plan["host"], text], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=40).returncode
    except (OSError, subprocess.TimeoutExpired) as e:
        code = type(e).__name__
    with lock:
        print(json.dumps(dict(run=run["run"], minute=run["minute"], start=round(at, 3), end=round(time.time(), 3), code=code)), flush=True)


def scenario(kind):
    """LIN01 alone: linux.py tunnel, normal or watch. T1071.004 self-test for R-NET-1, its harmless look-alike,
    and one ordinary query every two seconds that shows when a block starts and ends."""
    # scenario(): DNS test case — بيختار حالة اختبار لمراجعة الكشف أو متابعة الاتصال
    if kind == "tunnel":  # synthetic text cut into labels, as a tunnel client does
        names = [base64.b32encode(secrets.token_bytes(20)).decode().lower() + ".exfil.trident.test" for _ in range(30)]
    elif kind == "normal":  # a busy page: many ordinary names of one parent, and a few hashed ones of a content network
        words = "img static api login mail files print wiki docs news".split()
        names = [f"{w}{n}.corp.trident.test" for n in (1, 2, 3) for w in words] + [secrets.token_hex(8) + ".cdn.trident.test" for _ in range(6)]
    elif kind == "watch":
        names = [name for i in range(75) for name in ("files.corp.trident.test", None)]
    else:
        raise SystemExit("tunnel, normal or watch")
    return dict(start=int(time.time()) + 1, server="10.41.20.1", runs=[dict(run=kind, minute=0, steps=[[i, "dns", n] for i, n in enumerate(names) if n])])


def main():
    # main(): scheduled run — بيقرا الخطة وبيشغّل كل خطوة في ميعادها
    plan = scenario(sys.argv[1]) if len(sys.argv) > 1 else json.load(sys.stdin)
    todo = sorted((plan["start"] + 60 * r["minute"] + s[0], i, r, s) for i, r in enumerate(plan["runs"]) for s in r["steps"])
    jobs = []
    for at, _, run, (_, what, text) in todo:
        time.sleep(max(0, at - time.time()))
        jobs.append(threading.Thread(target=step, args=(plan, run, what, text)))
        jobs[-1].start()
    for j in jobs:
        j.join()


if __name__ == "__main__":
    main()
