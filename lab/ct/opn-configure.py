"""Run on blue-soc. Idempotent OPNsense setup for the TRIDENT lab, through the OPNsense REST API.

Result: the lab LAN (vmbr411) is deny-by-default and logged. Only blue-soc may resolve DNS on the firewall and reach
the AI provider on 443. FortiGate (172.16.1.1) syslog on WAN UDP 514 is forwarded to blue-soc UDP 5514. OPNsense sends
its own filter log to blue-soc. A 'BLUE_BLOCK' alias (used by blue/drivers_live.OPNsenseBlock) is the response block list (empty until an approved action)."""
import json, sys, httpx
from pathlib import Path

env = dict(l.strip().split("=", 1) for l in open("/opt/trident/opnsense-api.env") if "=" in l)
c = httpx.Client(base_url=env["OPN_URL"], auth=(env["OPN_API_KEY"], env["OPN_API_SECRET"]), verify=False, timeout=60)
TAG = "TRIDENT: "


def ok(r, what):
    d = r.json() if r.headers.get("content-type", "").startswith("application/json") else {"raw": r.text[:200]}
    good = r.status_code == 200 and d.get("result", "saved") in ("saved", "ok", "deleted", "Disabled", "Enabled")
    print(("OK   " if good else "FAIL ") + what, "" if good else json.dumps(d)[:600])
    if not good:
        sys.exit(1)
    return d


def find(path, field, value):
    rows = c.get(path, params={"rowCount": -1}).json().get("rows", [])
    return next((r["uuid"] for r in rows if r.get(field) == value), None)


def upsert(base, root, key_field, key, body):
    uuid = find(f"/api/{base}/search_{'item' if root == 'alias' else 'rule'}", key_field, key)
    action = "set" if uuid else "add"
    noun = "item" if root == "alias" else "rule"
    path = f"/api/{base}/{action}_{noun}" + (f"/{uuid}" if uuid else "")
    return ok(c.post(path, json={root: body}), f"{action} {base} {key}")


# aliases
upsert("firewall/alias", "alias", "name", "trident_soc", dict(enabled="1", name="trident_soc", type="host", content="10.41.20.20", description=TAG + "SOC host"))
upsert("firewall/alias", "alias", "name", "trident_hosts", dict(enabled="1", name="trident_hosts", type="host", content="10.41.20.10\n10.41.20.31\n10.41.20.42", description=TAG + "DC01, WS01, LIN02"))
upsert("firewall/alias", "alias", "name", "trident_chatter", dict(enabled="1", name="trident_chatter", type="network", content="10.41.20.255/32\n255.255.255.255/32\n224.0.0.0/24\n239.255.255.250/32", description=TAG + "local name and device discovery"))
upsert("firewall/alias", "alias", "name", "trident_ai", dict(enabled="1", name="trident_ai", type="host", content="openrouter.ai", description=TAG + "AI provider (FQDN, resolved by the firewall)"))
upsert("firewall/alias", "alias", "name", "BLUE_BLOCK", dict(enabled="1", name="BLUE_BLOCK", type="host", content="", description=TAG + "Response block list, changed only after human approval"))
ok(c.post("/api/firewall/alias/reconfigure"), "alias reconfigure")

# LAN rules (lower sequence evaluates first)
rules = [
    dict(sequence="10", action="block", interface="lan,wan", direction="in", ipprotocol="inet", protocol="any", source_net="BLUE_BLOCK", destination_net="any", log="1", description=TAG + "response block list"),
    dict(sequence="20", action="pass", interface="lan", direction="in", ipprotocol="inet", protocol="TCP/UDP", source_net="trident_soc", destination_net="(self)", destination_port="53", log="0", description=TAG + "SOC DNS to firewall"),
    dict(sequence="30", action="pass", interface="lan", direction="in", ipprotocol="inet", protocol="TCP", source_net="trident_soc", destination_net="trident_ai", destination_port="443", log="1", description=TAG + "SOC to AI provider only"),
    dict(sequence="40", action="pass", interface="lan", direction="in", ipprotocol="inet", protocol="ICMP", icmptype="echoreq", source_net="10.41.20.41", destination_net="(self)", log="1", description=TAG + "containment probe path, LIN01 ping to firewall only"),
    dict(sequence="50", action="pass", interface="lan", direction="in", ipprotocol="inet", protocol="UDP", source_net="trident_hosts", destination_net="(self)", destination_port="123", log="0", description=TAG + "lab hosts, time from the firewall only"),
    # Windows sends these all the time. They never leave the segment, so they are dropped without a log line.
    dict(sequence="890", action="block", interface="lan", direction="in", ipprotocol="inet", protocol="any", source_net="lan", destination_net="trident_chatter", log="0", description=TAG + "local discovery, dropped without a log"),
    dict(sequence="900", action="block", interface="lan", direction="in", ipprotocol="inet46", protocol="any", source_net="any", destination_net="any", log="1", description=TAG + "lab default deny (logged)"),
]
for r in rules:
    upsert("firewall/filter", "rule", "description", r["description"], dict(enabled="1", quick="1", statetype="keep", **r))

# disable the factory allow-any rules on LAN
for row in c.get("/api/firewall/filter/search_rule", params={"rowCount": -1}).json()["rows"]:
    if row.get("description", "").startswith("Default allow LAN") and row.get("enabled") == "1" and not row.get("is_automatic"):
        ok(c.post(f"/api/firewall/filter/toggle_rule/{row['uuid']}/0"), "disable " + row["description"])

# FortiGate syslog port forward
nat = dict(disabled="0", interface="wan", ipprotocol="inet", protocol="udp",
           source=dict(network="172.16.1.1/32", port="", **{"not": "0"}), destination=dict(network="wanip", port="514", **{"not": "0"}),
           target="10.41.20.20", log="1", descr=TAG + "FortiGate syslog to SOC", **{"local-port": "5514", "pass": "pass"})
upsert("firewall/d_nat", "rule", "descr", nat["descr"], nat)

# remote syslog of OPNsense itself
dest = dict(enabled="1", transport="udp4", program="filterlog", level="info,notice,warn,err,crit,alert,emerg", hostname="10.41.20.20", port="5514", rfc5424="1", description=TAG + "SOC")
rows = c.get("/api/syslog/settings/search_destinations", params={"rowCount": -1}).json().get("rows", [])
uuid = next((r["uuid"] for r in rows if r.get("description") == dest["description"]), None)
ok(c.post("/api/syslog/settings/" + (f"set_destination/{uuid}" if uuid else "add_destination"), json={"destination": dest}), "syslog destination")

old = find("/api/firewall/alias/search_item", "name", "trident_block")
if old:
    ok(c.post(f"/api/firewall/alias/del_item/{old}"), "remove superseded alias trident_block")
ok(c.post("/api/firewall/alias/reconfigure"), "alias reconfigure")
ok(c.post("/api/firewall/filter/apply"), "filter apply")
r = c.post("/api/firewall/d_nat/apply"); print("d_nat apply", r.status_code, r.text[:120])
ok(c.post("/api/syslog/service/reconfigure"), "syslog reconfigure")

# response worker account: may only add, list and delete table entries (alias_util), nothing else
USER = "blue-soar"
rows = c.get("/api/auth/user/search", params={"rowCount": -1}).json()["rows"]
if not any(u["name"] == USER for u in rows):
    import secrets
    ok(c.post("/api/auth/user/add", json={"user": dict(name=USER, password=secrets.token_urlsafe(24), descr=TAG + "response worker",
                                                       priv="page-diagnostics-tables", shell="", disabled="0")}), "add user " + USER)
key = Path("/opt/trident/response.env")
if not key.exists():
    d = ok(c.post(f"/api/auth/user/add_api_key/{USER}", json={}), "API key for " + USER)
    key.touch(mode=0o600)
    key.write_text(f"OPN_KEY={d['key']}\nOPN_SECRET={d['secret']}\n")
print("DONE")
