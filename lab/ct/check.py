"""Verify a newly ingested LIN01 session is visible in the analyst console."""
import hmac
import os
import sys
import time
import httpx
from blue.store import Store

db=Store()
role="analyst"
password=hmac.digest(os.environ["BLUE_SECRET"].encode(),role.encode(),"sha256").hex()[:24]
def sessions():
    # sessions(): session IDs — بيرجّع معرّفات جلسات جهاز لينكس الأول من قاعدة الأحداث
    with db.transaction():
        return {r["event_id"] for r in db.all("events") if r["device"]=="LIN01" and r["kind"]=="session"}

if len(sys.argv)==1:
    with db.transaction():
        db.sql("UPDATE records SET value=value WHERE 0")
    print(",".join(sorted(sessions())))
else:
    before=set(sys.argv[1].split(","))
    with httpx.Client(auth=(role,password),trust_env=False) as client:
        for _ in range(30):
            new=sessions()-before
            if new:
                page=client.get("http://127.0.0.1:18041/telemetry").raise_for_status()
                if "Linux auth LIN01" in page.text:
                    print("PASS: new LIN01 session stored and feed visible",sorted(new))
                    break
            time.sleep(1)
        else:
            raise SystemExit("No new session verified. Check journalctl -u trident-auth on LIN01.")
