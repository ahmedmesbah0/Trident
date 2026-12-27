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
# Hosts the response policy knows and what can be done there. An action needs a driver and a probe on that host.
# On DC01 only a synthetic account can be disabled. The server itself is protected and every request for it is refused.
TARGETS = {"LIN01": ["block_ip"], "LIN02": ["block_ip", "isolate_host"], "DC01": ["disable_user"]}
# Tier 3 hosts a rule may block without a person. Remove the hosts to turn the automatic tier off.
AUTO = {"hosts": ["LIN01", "LIN02"], "ttl": 60, "per_hour": 6}
# Reviewed limits for the correlation rules: U = distinct accounts sprayed in 60 s, N = DNS queries, E = name entropy,
# K = services whose RC4 tickets one account asked for in 60 s.
LIMITS = {"U": 5, "N": 20, "E": 3.5, "K": 3}
# The lab uses a free model. This public price of the paid variant shows what the same work would cost (openrouter.ai, 2026-12-26).
PRICE = {"name": "nvidia/nemotron-3.5-super-vl", "in": 0.15, "out": 0.47}  # USD per million tokens
TOKENS = 100000  # external AI tokens per UTC day for Blue and GRC together, until the administrator sets another limit in the console


def asset(name):
    # asset(): stable asset ID — بيولّد نفس المعرّف للاسم حتى لو حالة الحروف اتغيّرت
    return str(uuid.uuid5(uuid.NAMESPACE_URL, "trident-lab/" + name.lower()))


def settings():
    # settings(): host settings — بيربط أسماء الأجهزة وعناوينها بمعرّفات الأصول
    return {
        "ASSET_MAP": {k: asset(n) for n, (ip, _, _) in HOSTS.items() for k in (n, ip)},
        "RESPONSE_TARGETS": {n: dict(asset=asset(n), ip=ip, role=role, criticality_tier=tier, can=TARGETS[n]) for n, (ip, role, tier) in HOSTS.items() if n in TARGETS},
        "AUTO_RESPONSE": AUTO,
        "RULE_LIMITS": LIMITS,
        "AI_PRICE": PRICE,
        "AI_DAILY_TOKENS": TOKENS,
    }


if __name__ == "__main__":
    path = Path(sys.argv[1] if len(sys.argv) > 1 else "/opt/trident/config.env")
    lines = [l for l in path.read_text().splitlines() if not re.match("(ASSET_MAP|RESPONSE_TARGETS|RULE_LIMITS|AUTO_RESPONSE|AI_PRICE|AI_DAILY_TOKENS)=", l)]
    lines += [f"{k}='{json.dumps(v, separators=(',', ':'))}'" for k, v in settings().items()]
    path.write_text("\n".join(lines) + "\n")  # keeps owner and mode
    print("hosts", ", ".join(HOSTS))
