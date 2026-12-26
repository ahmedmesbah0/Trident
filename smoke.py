"""Exercise the isolated Compose demo through its loopback-only console."""

import hmac
import json
import re
import time
from pathlib import Path

import httpx

from blue.lab import sample
from blue.store import now

secret = dict(x.split("=", 1) for x in Path(".env").read_text().splitlines())[
    "BLUE_SECRET"
]


def auth(name):
    return (name, hmac.digest(secret.encode(), name.encode(), "sha256").hex()[:24])


with httpx.Client(base_url="http://127.0.0.1:18041", trust_env=False) as c:
    for _ in range(30):
        try:
            if c.get("/").status_code == 401:
                break
        except httpx.HTTPError:
            pass
        time.sleep(1)
    else:
        raise RuntimeError("Service unavailable")
    trace = dict(mode="fixture HTTP", at=now())
    p = c.get(
        "/api/v1/assets/profile",
        params={"asset_id": sample["profile"]["asset_id"]},
        auth=auth("grc"),
    ).raise_for_status()
    trace["profile"] = p.json()
    trace["latency_ms"] = p.elapsed.total_seconds() * 1000
    for k, role in [("finding", "red"), ("incident", "grc")]:
        url = "/api/v1/" + k + "s"
        trace[k] = [
            c.post(url, json=d, auth=auth(role)).status_code for d in [sample[k], {}]
        ]
        assert trace[k] == [200, 422]
    assert c.get("/admin", auth=auth("analyst")).status_code == 403
    trace["audit"] = c.get("/admin/report", auth=auth("admin")).raise_for_status().json()["audit"]
    html = c.get("/", auth=auth("analyst")).raise_for_status().text
    for url, rule in re.findall(r'href="(/alert/[^"]+)">([^<]+)', html):
        detail = c.get(url, auth=auth("analyst")).raise_for_status().text
        Path("local").mkdir(exist_ok=True)
        Path("local", rule + ".html").write_text(detail, encoding="utf8")
        trace[rule] = url
    assert len([k for k in trace if "-01" in k]) == 3
    print(json.dumps(trace, indent=2))
