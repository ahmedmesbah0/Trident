"""Screenshots of both consoles through the loopback tunnels. Credentials come from the environment only.
Usage: screenshots.py OUT [blue|grc]. Run both halves at once to save time."""
import os, sys
from pathlib import Path
from playwright.sync_api import sync_playwright

import glob
EDGE = sorted(glob.glob(r"C:\Program Files (x86)\Microsoft\EdgeCore\*\msedge.exe") + glob.glob(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"))[-1]
only = sys.argv[2] if len(sys.argv) > 2 else ""
out = Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)
BLUE = ["overview", "events", "network", "incidents", "detection", "mitre", "ai", "response", "sources", "reports", "settings"]
GRC = ["overview", "timeline", "risks", "methods", "threats", "sla", "breach", "bia", "optimizer", "approvals", "incidents", "integration", "assets", "knowledge", "mapping", "compliance", "policies", "frameworks", "audit"]
# The FortiGate is a production firewall and these images go to a public repo: its rows and traffic counters are hidden.
HIDE = """() => {
  let last = '';
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT), nodes = [];
  while (walk.nextNode()) nodes.push(walk.currentNode);
  for (const n of nodes) {
    const t = n.textContent.trim();
    if (/^(FortiGate|OPNsense|Linux auth)\\b/.test(t)) last = t.split(' ')[0];
    if (t.startsWith('Since collector start') && last === 'FortiGate') n.textContent = 'Production traffic counters hidden in this image';
  }
  for (const r of document.querySelectorAll('tbody tr'))
    if (r.cells.length > 3 && r.cells[1].textContent.trim() === 'FortiGate')
      [...r.cells].forEach((c, i) => { if (i !== 1) c.textContent = 'hidden'; });
  return document.body.innerText.match(/FG[T0-9][0-9A-Z]{10,}|devid=|devname=/) ? 'identifier' : '';
}"""
errors = []
with sync_playwright() as p:
    browser = p.chromium.launch(executable_path=EDGE, headless=True)
    ctx = browser.new_context(viewport={"width": 1440, "height": 900}, ignore_https_errors=True,
                              http_credentials={"username": "analyst", "password": os.environ["BLUE_PW"]})
    page = ctx.new_page()
    for v in BLUE if only != "grc" else []:
        page.goto(f"http://127.0.0.1:18141/telemetry?view={v}", wait_until="networkidle")
        if page.evaluate(HIDE):
            sys.exit(f"{v}: FortiGate identifier on the page, no image saved")
        page.screenshot(path=str(out / f"blue-{v}.png"), full_page=True)
        print("blue", v)
    ctx.close()
    for role in ("ciso", "auditor") if only != "blue" else ():
        ctx = browser.new_context(viewport={"width": 1440, "height": 900}, ignore_https_errors=True,
                                  http_credentials={"username": role, "password": os.environ[role.upper() + "_PW"]})
        page = ctx.new_page()
        page.on("pageerror", lambda e: errors.append(str(e)))
        for v in (GRC if role == "ciso" else ["overview", "audit"]):
            page.goto(f"https://localhost:18443/#{v}", wait_until="networkidle")
            page.reload(wait_until="networkidle")
            page.wait_for_timeout(700)
            if "Could not load" in page.inner_text("#view"):
                errors.append(f"{v}: {page.inner_text('#view')}")
            page.screenshot(path=str(out / f"grc-{role}-{v}.png"), full_page=True)
            print("grc", role, v)
        ctx.close()
    browser.close()
sys.exit("\n".join(errors) if errors else 0)
