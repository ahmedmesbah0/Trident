"""Read-only lab checks. No seeding or simulated incidents."""

import hmac
from pathlib import Path

import httpx

secret = dict(
    x.split("=", 1) for x in Path(".env").read_text().splitlines() if "=" in x
)["BLUE_SECRET"]
with httpx.Client(base_url="http://127.0.0.1:18041", trust_env=False) as client:
    for route, role, expected in [
        ("/telemetry", None, 401),
        ("/telemetry", "analyst", 200),
        ("/admin", "analyst", 403),
        ("/admin", "admin", 200),
        ("/lab", "admin", 404),
        ("/api/v1/assets/profile", "grc", 404),
    ]:
        auth = (
            (role, hmac.digest(secret.encode(), role.encode(), "sha256").hex()[:24])
            if role
            else None
        )
        response = client.get(route, auth=auth)
        print(route, role, response.status_code)
        if response.status_code != expected:
            raise SystemExit(1)

# The TLS test is optional when only the console has been deployed.
import os
import ssl

if os.getenv("CHECK_TLS") == "1":
    with httpx.Client(
        base_url=os.environ["INGEST_URL"],
        trust_env=False,
        verify=ssl.create_default_context(cafile=os.environ["BLUE_CA"]),
    ) as client:
        for method, path, status in [
            ("GET", "/telemetry", 404),
            ("POST", "/api/v1/telemetry", 401),
        ]:
            code = client.request(method, path, json={}).status_code
            print("TLS", method, path, code)
            if code != status:
                raise SystemExit(1)
