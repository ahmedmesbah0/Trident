"""LIN01 only. Forward actual local su PAM records (sessions and failed authentication) over pinned HTTPS."""
import json
import os
import socket
import ssl
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

if socket.gethostname().split(".")[0].upper() != "LIN01":
    raise SystemExit("Wrong host")
cursor = Path("state/cursor")
with httpx.Client(verify=ssl.create_default_context(cafile="soc.crt"),
                  auth=("LIN01",os.environ["BLUE_COLLECTOR_PASSWORD"]),
                  trust_env=False, timeout=10) as client:
    while True:
        cmd=["journalctl","-q","--no-pager","-o","json","-t","su"]
        if cursor.exists():
            cmd.extend(["--after-cursor",cursor.read_text()])
        else:
            cmd.extend(["--since","-1min"])
        for line in subprocess.check_output(cmd).decode().splitlines():
            j=json.loads(line)
            msg=j.get("MESSAGE","")
            failed=isinstance(msg,str) and "pam_unix(su:auth): authentication failure" in msg
            if failed or isinstance(msg,str) and "pam_unix(su:session)" in msg:
                stamp=datetime.fromtimestamp(int(j["__REALTIME_TIMESTAMP"])/1e6,timezone.utc)
                event=dict(vendor="Linux auth",device="LIN01",timestamp_utc=stamp.isoformat(),
                    user=j.get("_AUDIT_LOGINUID"),process=j.get("_EXE"),raw_log=line,
                    code=int(j.get("PRIORITY",0)),kind="failure" if failed else "session" if "session opened" in msg else "event")
                reply=client.post("https://10.41.20.20:18042/api/v1/telemetry",json=event)
                reply.raise_for_status()
                print(reply.status_code,reply.json()["event_id"],flush=True)
            cursor.with_suffix(".new").write_text(j["__CURSOR"])
            cursor.with_suffix(".new").replace(cursor)
        time.sleep(3)
