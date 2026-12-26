"""blue-soc only. Rebuilds ASSET_MAP and RESPONSE_TARGETS in config.env from one list of lab hosts.

Host events are matched by name and firewall events by address, so each host appears under both.
DC01 is listed as a response target on purpose: the policy must be seen refusing it, not failing to find it."""
import json, re, sys, uuid
from pathlib import Path

HOSTS = {  # name: address, role, tier (tier must equal the GRC registry)
    "LIN01": ("10.41.20.41", "linux", 3),
    "LIN02": ("10.41.20.42", "linux", 3),
    "WS01": ("10.41.20.31", "client", 3),
    "DC01": ("10.41.20.10", "dc", 1),
}
# Hosts the response policy knows. Only LIN01 has a probe, so only LIN01 can really be blocked.
TARGETS = ("LIN01", "DC01")
# Reviewed limits for the correlation rules: U = distinct accounts sprayed in 60 s, N = DNS queries, E = name entropy.
LIMITS = {"U": 5, "N": 20, "E": 3.5}


def asset(name):
    return str(uuid.uuid5(uuid.NAMESPACE_URL, "trident-lab/" + name.lower()))


def settings():
    return {
        "ASSET_MAP": {k: asset(n) for n, (ip, _, _) in HOSTS.items() for k in (n, ip)},
        "RESPONSE_TARGETS": {n: dict(asset=asset(n), ip=ip, role=role, criticality_tier=tier) for n, (ip, role, tier) in HOSTS.items() if n in TARGETS},
        "RULE_LIMITS": LIMITS,
    }


if __name__ == "__main__":
    path = Path(sys.argv[1] if len(sys.argv) > 1 else "/opt/trident/config.env")
    lines = [l for l in path.read_text().splitlines() if not re.match("(ASSET_MAP|RESPONSE_TARGETS|RULE_LIMITS)=", l)]
    lines += [f"{k}='{json.dumps(v, separators=(',', ':'))}'" for k, v in settings().items()]
    path.write_text("\n".join(lines) + "\n")  # keeps owner and mode
    print("hosts", ", ".join(HOSTS))
