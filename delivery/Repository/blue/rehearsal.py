"""Approver-only intents for one disposable endpoint. No arbitrary addresses."""

import hmac
import json
import os
import time
from pathlib import Path

from .store import now, uid


def root():
    # root(): exchange folder path or None — بيرجّع مسار فولدر التبادل أو ولا حاجة
    path = os.getenv("LAB_EXCHANGE")
    return Path(path) if path else None


def ready():
    # ready(): check the endpoint is idle and ready — بيتأكد إن النقطة فاضية وجاهزة
    try:
        path = root()
        return bool(
            path
            and 0
            <= time.time() - json.loads((path / "ready.json").read_text())["at"]
            < 4
            and not (path / "request.json").exists()
            and not (path / "running.json").exists()
        )
    except (KeyError, OSError, ValueError):
        return False


def ticket(secret, action):
    # ticket(): build a signed one-time ticket — بيعمل تذكرة موقّعة تتستخدم مرة واحدة
    nonce = f"{int(time.time())}-{uid()}"
    return (
        nonce
        + "."
        + hmac.digest(
            secret.encode(), ("endpoint:" + action + ":" + nonce).encode(), "sha256"
        ).hex()
    )


def authorize(db, secret, action, token, actor):
    # authorize(): verify approver ticket, store nonce — بيتأكد من تذكرة الموافق ويسجّلها
    if actor != "approver" or action not in ("block", "isolate"):
        return False
    try:
        nonce, sig = token.split(".")
        if not 0 <= time.time() - int(nonce.split("-")[0]) < 120:
            return False
        expected = hmac.digest(
            secret.encode(), ("endpoint:" + action + ":" + nonce).encode(), "sha256"
        ).hex()
        if not hmac.compare_digest(expected, sig):
            return False
    except (TypeError, ValueError):
        return False
    return db.put("rehearsal_tickets", nonce, dict(action=action, actor=actor)) == 201


def enqueue(db, action, actor):
    # enqueue(): record the queued trial job — بيسجّل التجربة في الطابور بس
    key = uid()
    job = dict(id=key, action=action, at=time.time())
    record = dict(job, actor=actor, created=now(), state="queued", target="endpoint")
    db.put("trials", key, record)
    db.log(trial=key, action=action, actor=actor, target="endpoint")
    return job


def dispatch(job):
    # dispatch(): write the request file atomically — بيكتب ملف الطلب للفولدر بأمان
    folder = root()
    tmp = folder / (job["id"] + ".tmp")
    tmp.write_text(json.dumps(job))
    try:
        os.link(tmp, folder / "request.json")
    finally:
        tmp.unlink(missing_ok=True)


def refresh(db):
    # refresh(): sync trial states from the folder — بيحدّث حالات التجارب من الفولدر
    folder = root()
    if not folder:
        return
    for trial in db.all("trials"):
        if trial["state"] not in ("queued", "unconfirmed"):
            continue
        path = folder / (trial["id"] + ".json")
        if path.exists():
            info = json.loads(path.read_text())
            if info["id"] != trial["id"] or info["action"] != trial["action"]:
                continue
            trial.update(
                {
                    k: info[k]
                    for k in ("before", "during", "after", "state", "verified")
                    if k in info
                }
            )
        elif time.time() - trial["at"] > 25 and trial["state"] == "queued":
            trial.update(state="unconfirmed", verified=False)
        else:
            continue
        db.put("trials", trial["id"], trial, True)
        db.log(
            actor="lab",
            trial=trial["id"],
            state=trial["state"],
            verified=trial.get("verified", False),
        )
