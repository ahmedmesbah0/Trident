"""LIN01 and LIN02. Forward real su, sudo and SSH login records, and keyed audit records where auditd runs, over pinned HTTPS."""
import json
import os
import re
import socket
import ssl
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

HOST = socket.gethostname().split(".")[0].upper()
if HOST not in ("LIN01", "LIN02"):
    raise SystemExit("Wrong host")
AUDIT = Path("/var/log/audit/audit.log")
cursor, place = Path("state/cursor"), Path("state/audit")


def save(path, text):
    # save(): atomic save — بيكتب النص في ملف مؤقت وبعدين بيستبدل الملف الأصلي
    path.with_suffix(".new").write_text(text)
    path.with_suffix(".new").replace(path)


def login(j, line):
    """One journal record of su, sudo or sshd, or None when it is not a login result."""
    # login(): login result — بيستخرج نتيجة تسجيل الدخول وبيتجاهل السجلات التانية
    msg = j.get("MESSAGE", "")
    if not isinstance(msg, str):
        return None
    # sshd names the account and the source only in this line. The log-on graph needs both.
    remote = re.match(r"Accepted \S+ for (\S+) from (\d+\.\d+\.\d+\.\d+) port ", msg)
    failed = "authentication failure" in msg and "pam_unix(su:auth)" in msg or msg.startswith("Failed password")
    if not (failed or remote or re.search(r"pam_unix\((su|sudo|sshd):session\)", msg)):
        return None
    stamp = datetime.fromtimestamp(int(j["__REALTIME_TIMESTAMP"]) / 1e6, timezone.utc)
    source = re.search(r" from (\d+\.\d+\.\d+\.\d+) port ", msg)
    return dict(vendor="Linux auth", device=HOST, timestamp_utc=stamp.isoformat(), user=remote[1] if remote else j.get("_AUDIT_LOGINUID"),
                process=j.get("_EXE"), raw_log=line, code=int(j.get("PRIORITY", 0)), src_ip=source and source[1],
                kind="failure" if failed else "remote" if remote else "session" if "session opened" in msg else "event")


def journal():
    # journal(): journal cursor — بيقرا سجلات الدخول من آخر نقطة وقف عندها
    cmd = ["journalctl", "-q", "--no-pager", "-o", "json", "-t", "su", "-t", "sudo", "-t", "sshd", "-t", "sshd-session"]
    cmd += ["--after-cursor", cursor.read_text()] if cursor.exists() else ["--since", "-1min"]
    for line in subprocess.check_output(cmd).decode().splitlines():
        j = json.loads(line)
        yield login(j, line), lambda j=j: save(cursor, j["__CURSOR"])


def audited():
    """Keyed SYSCALL records since the last read. A rotated log is read from its start.

    An outbound connection is two records with one ID: SYSCALL, then SOCKADDR with the destination."""
    # audited(): audit records — بيجمع سجلات التدقيق الجديدة وبيراعي تبديل ملف السجل
    from blue.agents import audit, endpoint
    waiting = None
    inode, offset = json.loads(place.read_text()) if place.exists() else (None, None)
    with AUDIT.open("rb") as f:
        info = os.fstat(f.fileno())
        if inode != info.st_ino or offset > info.st_size:
            offset = info.st_size if inode is None else 0
            save(place, json.dumps([info.st_ino, offset]))
        f.seek(offset)
        for raw in f:
            if not raw.endswith(b"\n"):
                return
            begin, offset = offset, offset + len(raw)
            line = raw.decode("utf-8", "replace").rstrip("\n")
            number = re.search(r"msg=audit\(([\d.:]+)\)", line)
            event = audit(line, HOST) if line.startswith("type=SYSCALL ") and " key=(null)" not in line else None
            if waiting and number and number[1] != waiting[0]:  # the destination never came, send what there is
                yield waiting[2], lambda at=begin: save(place, json.dumps([info.st_ino, at]))
                waiting = None
            if event and event["audit_key"] == "outbound":
                waiting = number[1], begin, event
                continue
            if waiting and number and number[1] == waiting[0] and line.startswith("type=SOCKADDR "):
                target, event = endpoint(line), waiting[2]
                if target:
                    event.update(kind="connection", dst_ip=target[0], dstport=target[1], raw_log=event["raw_log"] + " " + line)
                waiting = None
            yield event, lambda at=waiting[1] if waiting else offset: save(place, json.dumps([info.st_ino, at]))


def main():
    # main(): event delivery — بيجمع أحداث الدخول والتدقيق ويبعتها لمركز المراقبة
    with httpx.Client(verify=ssl.create_default_context(cafile="soc.crt"), auth=(HOST, os.environ["BLUE_COLLECTOR_PASSWORD"]),
                      trust_env=False, timeout=10) as client:
        while True:
            for read in [journal] + [audited] * AUDIT.exists():
                done = None
                for event, done in read():
                    if event:
                        reply = client.post("https://10.41.20.20:18042/api/v1/telemetry", json=event)
                        if reply.status_code != 422:  # a rejected record is already in quarantine, do not repeat it
                            reply.raise_for_status()
                        print(reply.status_code, event["vendor"], event["kind"], flush=True)
                        done()
                if done:
                    done()
            time.sleep(3)


if __name__ == "__main__":
    main()
