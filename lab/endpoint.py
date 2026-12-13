"""Only deployed on the internal exercise network. No remote control listener."""

import ipaddress
import json
import os
import socket
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from uuid import UUID

root = Path("/exchange")
role = os.environ["LAB_ROLE"]


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(204)
        self.end_headers()

    def log_message(self, *args):
        pass


def write(name, data):
    path = (Path("/probes") if role != "endpoint" else root) / name
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data))
    tmp.replace(path)


def reach(ip):
    try:
        with socket.create_connection((ip, 8041), timeout=0.4) as s:
            s.sendall(b"GET / HTTP/1.0\r\n\r\n")
            return b" 204 " in s.recv(128)
    except OSError:
        return False


def probe():
    while True:
        try:
            target = socket.gethostbyname("endpoint")
            start = time.time()
            write(role + ".json", dict(at=start, ok=reach(target)))
        except OSError:
            pass
        time.sleep(0.25)


def check(peers):
    # Require samples taken after the rule transition, independently of nft status.
    start = time.time()
    result = {name + "_out": reach(ip) for name, ip in peers.items()}
    while time.time() - start < 3:
        for name in peers:
            try:
                r = json.loads((Path("/probes") / (name + ".json")).read_text())
            except (OSError, ValueError):
                continue
            if r["at"] >= start:
                result[name + "_in"] = r["ok"]
        if len(result) == 4:
            break
        time.sleep(0.1)
    return result


def nft(s):
    subprocess.run(["nft", "-f", "-"], text=True, input=s + "\n", check=True, timeout=3)


def allowed(result):
    return len(result) == 4 and all(result.values())


def apply(job):
    peers = {
        name: str(ipaddress.IPv4Address(socket.gethostbyname(name)))
        for name in ["sender", "control"]
    }
    if len(set(peers.values())) != 2:
        raise RuntimeError("conflicting peers")
    before = check(peers)
    if not allowed(before):
        return dict(state="precheck failed", before=before)
    isolate = job["action"] == "isolate"
    rule = (
        'iifname != "lo" drop'
        if isolate
        else f"ip saddr {peers['sender']} tcp dport 8041 drop"
    )
    rules = [
        "add table inet trident_trial",
        "add chain inet trident_trial ingress { type filter hook input priority 0; policy accept; }",
        "add rule inet trident_trial ingress " + rule,
    ]
    if isolate:
        rules.extend(
            [
                "add chain inet trident_trial egress { type filter hook output priority 0; policy accept; }",
                'add rule inet trident_trial egress oifname != "lo" drop',
            ]
        )
    try:
        nft("\n".join(rules))
        during = check(peers)
        expected = {
            "sender_in": False,
            "control_in": not isolate,
            "sender_out": not isolate,
            "control_out": not isolate,
        }
        time.sleep(2)
    finally:
        nft("delete table inet trident_trial")
    after = check(peers)
    return dict(
        state="restored" if allowed(after) else "recovery failed",
        verified=during == expected,
        before=before,
        during=during,
        after=after,
    )


def worker():
    os.chown(root, 65532, 65532)
    os.chown("/probes", 65532, 65532)
    # Remove only our dedicated table if a process restart interrupted a rehearsal.
    nft("destroy table inet trident_trial")
    (root / "running.json").unlink(missing_ok=True)
    while True:
        write("ready.json", dict(at=time.time()))
        if (root / "request.json").exists():
            (root / "request.json").replace(root / "running.json")
            try:
                data = json.loads((root / "running.json").read_text())
                key = str(UUID(data["id"]))
                if (
                    data["action"] in ("block", "isolate")
                    and 0 <= time.time() - data["at"] < 8
                ):
                    try:
                        result = apply(data)
                    except Exception:
                        nft("destroy table inet trident_trial")
                        result = dict(state="failed", verified=False)
                    write(
                        key + ".json",
                        dict(result, id=key, action=data["action"], at=time.time()),
                    )
            finally:
                (root / "running.json").unlink(missing_ok=True)
        time.sleep(0.25)


if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", 8041), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    if role == "endpoint":
        worker()
    else:
        probe()
