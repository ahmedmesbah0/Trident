"""Explicit one-shot API-04 outbox delivery from a lab database."""

import os

import httpx

from blue.incidents import flush
from blue.store import Store


def deliver():
    # deliver(): one-shot outbox send — بيبعت الحوادث المعلّقة للـ GRC مرة واحدة
    url = os.environ["GRC_URL"]
    token = os.environ["GRC_TOKEN"]
    if not url.startswith("https://") or not token or os.environ.get("MODE") != "lab":
        raise RuntimeError("lab GRC configuration required")
    db = Store(os.environ["DATABASE_URL"])
    with httpx.Client(
        base_url=url, headers={"Authorization": "Bearer " + token},
        trust_env=False,
        verify=os.environ.get("GRC_CA") or True,
    ) as client:
        with db.transaction():
            flush(db, client)
            print(
                [
                    {k: o.get(k) for k in ("state", "code", "tries", "next")}
                    for o in db.all("outbox")
                ]
            )


if __name__ == "__main__":
    deliver()
