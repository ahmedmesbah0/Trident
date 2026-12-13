"""Explicitly run both temporary containment trials on the disposable Docker endpoint."""

import hmac
import re
import time
from pathlib import Path

import httpx


def check():
    secret = dict(
        l.split("=", 1) for l in Path(".env").read_text().splitlines() if "=" in l
    )["BLUE_SECRET"]

    def auth(actor):
        return actor, hmac.digest(secret.encode(), actor.encode(), "sha256").hex()[:24]

    with httpx.Client(
        base_url="http://127.0.0.1:18041", auth=auth("approver"), trust_env=False
    ) as c:
        for action in ("block", "isolate"):
            url = "/lab/" + action
            page = c.get("/lab").raise_for_status().text
            match = re.search(
                'action="'
                + url
                + '"><input type="hidden" name="ticket" value="([^"]+)"',
                page,
            )
            if not match:
                raise RuntimeError("Endpoint not ready")
            data = dict(ticket=match[1])
            assert c.post(url, data=data, auth=auth("analyst")).status_code == 403
            response = c.post(url, data=data)
            if response.status_code != 303:
                raise RuntimeError(response.status_code)
            assert c.post(url, data=data).status_code == 403
            for _ in range(25):
                time.sleep(1)
                page = c.get("/lab").raise_for_status().text
                if "· queued ·" not in page:
                    break
            first = page.split("Verification history</h2>")[1].split("</article>")[0]
            print(action, re.sub("<[^>]+>", " ", first).strip()[:350])
            if "restored · verified" not in first:
                raise RuntimeError("Trial did not verify")


if __name__ == "__main__":
    check()
