import hmac
import pathlib
import secrets

env = pathlib.Path(".env")
if not env.exists():
    with env.open("x") as f:
        for name in ["DB_PASSWORD", "BLUE_SECRET"]:
            print(name + "=" + secrets.token_hex(32), file=f)
key = dict(line.split("=", 1) for line in env.read_text().splitlines() if "=" in line)[
    "BLUE_SECRET"
]
if not key:
    raise SystemExit("Empty BLUE_SECRET. Generate a fresh private .env first.")
for name in [
    "analyst",
    "approver",
    "admin",
    "red",
    "grc",
    "FortiGate",
    "OPNsense",
    "DC01",
    "WS01",
    "LIN01",
    "LIN02",
]:
    print(name, hmac.digest(key.encode(), name.encode(), "sha256").hex()[:24])
