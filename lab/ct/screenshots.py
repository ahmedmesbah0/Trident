"""Screenshots of both consoles through the loopback tunnels. Credentials come from the environment only.
Usage: screenshots.py OUT [blue|grc]. Run both halves at once to save time."""
import os, sys
from pathlib import Path
from playwright.sync_api import sync_playwright

import glob
EDGE = sorted(glob.glob(r"C:\Program Files (x86)\Microsoft\EdgeCore\*\msedge.exe") + glob.glob(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"))[-1]
only = sys.argv[2] if len(sys.argv) > 2 else ""
out = Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)
BLUE = ["overview", "events", "network", "movement", "incidents", "detection", "mitre", "ai", "response", "sources", "reports", "settings"]
GRC = ["overview", "timeline", "risks", "methods", "threats", "sla", "breach", "bia", "optimizer", "approvals", "incidents", "integration", "assets", "knowledge", "mapping", "compliance", "policies", "frameworks", "audit"]
# The FortiGate is a production firewall and these images go to a public repo. Its rows and numbers are hidden,
# and so is every total that would give its number away by subtraction.
HIDE = """() => {
  const sources = /^(FortiGate|OPNsense|Linux auth|Linux auditd|Windows Security|Windows Defender|Sysmon|Suricata)$/;
  const mixed = /^(\\d+ matching|\\d+[^\\d]\\d+ of \\d+|\\d+ events · Window.*)$/;
  const totals = ['Stored events', 'connection', 'denied', 'dns', 'event'];
  let last = '', before = '';
  const walk = document.createTreeWalker(document.querySelector('main') || document.body, NodeFilter.SHOW_TEXT), nodes = [];
  while (walk.nextNode()) if (walk.currentNode.textContent.trim() && !walk.currentNode.parentElement.closest('table,select,script,style')) nodes.push(walk.currentNode);
  for (const n of nodes) {
    const t = n.textContent.trim();
    if (sources.test(t) || ['H1', 'H2', 'H3'].includes(n.parentElement.tagName) && !t.startsWith('No strong')) last = t;
    else if (last === 'FortiGate' && /\\d/.test(t) && !t.startsWith('Quiet means')) n.textContent = ' hidden in this image';
    else if (mixed.test(t) || totals.includes(before) && /^\\d+$/.test(t)) n.textContent = 'hidden';
    before = t;
  }
  // The activity charts count every feed together, so their quiet minutes show the firewall.
  for (const g of document.querySelectorAll('.graph')) g.textContent = 'Chart hidden in this image';
  // One hidden row per table is enough to show that the feed arrives. How many there are is also a traffic figure.
  for (const t of document.querySelectorAll('tbody'))
    [...t.rows].filter(r => r.cells.length > 3 && r.cells[1].textContent.trim() === 'FortiGate')
      .forEach((r, n) => n ? r.remove() : [...r.cells].forEach((c, i) => { if (i !== 1) c.textContent = 'hidden'; }));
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
    if only != "grc":
        # One case page per scenario. They hold records of the lab hosts and OPNsense only, the script stops when one does not.
        page.goto("http://127.0.0.1:18141/telemetry?view=incidents")
        links = page.eval_on_selector_all("a[href^='/incident/']", "a => a.map(x => [x.textContent.trim().split(' ')[0], x.getAttribute('href')])")
        for rule, link in reversed(dict(reversed(links)).items()):
            if rule[:2] in ("R-", "G-"):
                page.goto("http://127.0.0.1:18141" + link, wait_until="networkidle")
                if "FortiGate" in page.inner_text("article") or page.evaluate(HIDE):
                    sys.exit(f"{rule}: FortiGate record in the case, no image saved")
                page.screenshot(path=str(out / f"case-{rule}.png"), full_page=True)
                print("case", rule)
    ctx.close()
    if only != "grc" and "ADMIN_PW" in os.environ:
        ctx = browser.new_context(viewport={"width": 1440, "height": 900}, http_credentials={"username": "admin", "password": os.environ["ADMIN_PW"]})
        page = ctx.new_page()
        page.goto("http://127.0.0.1:18141/admin", wait_until="networkidle")
        page.screenshot(path=str(out / "blue-admin.png"), full_page=True)
        print("blue admin")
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
