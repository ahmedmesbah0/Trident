"""Screenshots of both consoles through the loopback tunnels. Credentials come from the environment only."""
import os, sys
from pathlib import Path
from playwright.sync_api import sync_playwright

import glob
EDGE = sorted(glob.glob(r"C:\Program Files (x86)\Microsoft\EdgeCore\*\msedge.exe") + glob.glob(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"))[-1]
out = Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)
BLUE = ["overview", "events", "network", "incidents", "detection", "mitre", "ai", "response", "sources", "reports", "settings"]
GRC = ["overview", "risks", "bia", "optimizer", "approvals", "incidents", "integration", "assets", "knowledge", "mapping", "compliance", "policies", "frameworks", "audit"]
with sync_playwright() as p:
    browser = p.chromium.launch(executable_path=EDGE, headless=True)
    ctx = browser.new_context(viewport={"width": 1440, "height": 900}, ignore_https_errors=True,
                              http_credentials={"username": "analyst", "password": os.environ["BLUE_PW"]})
    page = ctx.new_page()
    for v in BLUE:
        page.goto(f"http://127.0.0.1:18141/telemetry?view={v}", wait_until="networkidle")
        page.screenshot(path=str(out / f"blue-{v}.png"), full_page=True)
        print("blue", v)
    ctx.close()
    for role in ("ciso", "auditor"):
        ctx = browser.new_context(viewport={"width": 1440, "height": 900}, ignore_https_errors=True,
                                  http_credentials={"username": role, "password": os.environ[role.upper() + "_PW"]})
        page = ctx.new_page()
        for v in (GRC if role == "ciso" else ["overview", "audit"]):
            page.goto(f"https://localhost:18443/#{v}", wait_until="networkidle")
            page.reload(wait_until="networkidle")
            page.wait_for_timeout(700)
            page.screenshot(path=str(out / f"grc-{role}-{v}.png"), full_page=True)
            print("grc", role, v)
        ctx.close()
    browser.close()
