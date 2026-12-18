import json
from pathlib import Path
from uuid import NAMESPACE_DNS, uuid5

sample = json.loads(Path("tests/blue.json").read_text())
roles = [
    "linux",
    "dc",
    "client",
    "fortigate",
    "cisco",
    "web",
    "api",
    "chatbot",
    "siem",
    "grc",
    "management",
    "gateway",
]
protected = {
    "dc",
    "siem",
    "grc",
    "management",
    "gateway",
    "fortigate",
    "cisco",
    "proxmox",
    "opnsense",
}
assets = {}
for i, role in enumerate(roles):
    p = sample["profile"].copy()
    if i:
        p.update(
            hostname="lab-" + role,
            asset_id=str(uuid5(NAMESPACE_DNS, role + ".invalid")),
            ip_or_url=f"192.0.2.{10 + i}",
            criticality_tier=1 if role in protected else 3 + i % 2,
        )
    p.update(
        owner="team-" + str(i % 3),
        role=role,
        depends_on={"web": ["api"], "chatbot": ["api"], "client": ["dc"]}.get(role, []),
        version="lab-1",
    )
    assets[p["asset_id"]] = p
identities = ["test-user", "analyst", "approver", "admin", "red", "grc"]
