import secrets, pathlib, hmac

env = pathlib.Path(".env")
if not env.exists():
    with env.open("x") as f:
        for name in ["DB_PASSWORD", "BLUE_SECRET"]:
            print(name + "=" + secrets.token_hex(32), file=f)
key = dict(line.split("=", 1) for line in env.read_text().splitlines())["BLUE_SECRET"]
for name in ["analyst", "approver", "admin", "red", "grc"]:
    print(name, hmac.digest(key.encode(), name.encode(), "sha256").hex()[:24])
