"""Collector-only lab endpoint. Synthetic retention requires explicit consent."""

import hashlib
import hmac
import ipaddress
import json
import os
from collections import Counter
from datetime import timedelta
from uuid import NAMESPACE_URL, uuid5

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.security import HTTPBasic

from .events import instant
from .profiles import fresh, lookup
from .store import Store, encode, now

app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
db = Store()
sources = {
    "FortiGate": {"FortiGate"},
    "OPNsense": {"OPNsense"},
    "WS01": {"Windows Security", "Sysmon"},
    "DC01": {"Windows Security", "Sysmon"},
    "LIN01": {"Linux auditd", "Linux auth"},
    "LIN02": {"Linux auditd", "Linux auth"},
    "WEB01": {"Web access"},
}


def authenticate(c=Depends(HTTPBasic())):
    # authenticate(): check lab feed credentials — بيتأكد من بيانات دخول الفيد
    if os.getenv("SYNTHETIC_LAB") != "yes":
        raise HTTPException(403)
    expected = hmac.digest(
        os.environ["BLUE_SECRET"].encode(), c.username.encode(), "sha256"
    ).hex()[:24]
    if c.username not in sources or not hmac.compare_digest(expected, c.password):
        raise HTTPException(401)
    return c.username


# What a single record can point to. A hint is context for the analyst, not a detection, and no score uses it.
HINTS = {
    "cron": "T1053.003",
    "systemd": "T1543.002",
    "sudoers": "T1548.003",
    ("Sysmon", 19): "T1546.003",
    ("Sysmon", 20): "T1546.003",
    ("Sysmon", 21): "T1546.003",
}


def canonical(row, actor):
    # canonical(): normalize and validate one record — بيظبط ويتأكد من السجل الواحد
    if row["vendor"] not in sources[actor] or not row["device"] or not row["raw_log"]:
        raise ValueError
    if actor not in ("FortiGate", "OPNsense") and row["device"] != actor:
        raise ValueError
    for key in ("device", "raw_log", "kind", "timestamp_utc"):
        if not isinstance(row[key], str):
            raise ValueError
    stamp = instant(row["timestamp_utc"])
    if stamp > instant(now()) + timedelta(minutes=5):
        raise ValueError
    event = {
        k: row.get(k)
        for k in (
            "vendor",
            "device",
            "raw_log",
            "user",
            "process",
            "mitre_hint",
            "audit_key",
            "action",
            "srcport",
            "dstport",
            "proto",
            "policyid",
            "qname",
            "qtype",
            "logid",
            "type",
            "subtype",
            "level",
            "tz",
        )
    }
    if any(
        event[k] is not None and not isinstance(event[k], str)
        for k in ("user", "qname", "process", "audit_key")
    ):
        raise ValueError
    if any(v is not None and type(v) not in (int, str) for v in event.values()):
        raise ValueError
    for key in ("service", "etype"):  # Kerberos ticket requests only
        if row.get(key) is not None:
            if not isinstance(row[key], str):
                raise ValueError
            event[key] = row[key]
    for key in ("src_ip", "dst_ip"):
        event[key] = str(ipaddress.ip_address(row[key])) if row.get(key) else None
    event.update(
        timestamp_utc=stamp.isoformat().replace("+00:00", "Z"),
        kind=row["kind"],
        code=int(row["code"]),
        dns_entropy=float(row.get("dns_entropy", 0)),
        source=row["vendor"],
    )
    if not 0 <= event["dns_entropy"] <= 8:
        raise ValueError
    event["mitre_hint"] = (
        event["mitre_hint"]
        or HINTS.get(event["audit_key"])
        or HINTS.get((event["vendor"], event["code"]))
    )
    digest = hashlib.sha256(encode(event).encode()).hexdigest()
    event.update(
        event_id=str(uuid5(NAMESPACE_URL, digest)),
        fingerprint=digest,
        received_utc=now(),
        host_id=None,
        criticality_tier=None,
        profile_stale=True,
    )
    return event


def enrich(event):
    # enrich(): attach asset profile from GRC — بيضيف بروفايل الأصل من نظام الحوكمة
    address = (
        event["src_ip"]
        if event["vendor"] in ("FortiGate", "OPNsense")
        else event["device"]
    )
    key = json.loads(os.getenv("ASSET_MAP") or "{}").get(address)
    url = os.getenv("GRC_URL", "")
    if not key or not url.startswith("https://") or not os.getenv("GRC_TOKEN"):
        return
    with httpx.Client(
        base_url=url,
        headers={"Authorization": "Bearer " + os.environ["GRC_TOKEN"]},
        trust_env=False,
        verify=os.getenv("GRC_CA") or True,
    ) as client:
        ctx = lookup(key, client)
    if fresh(ctx) and ctx["ms"] < 500:
        p = ctx["profile"]
        match = (
            p["ip_or_url"]
            if event["vendor"] in ("FortiGate", "OPNsense")
            else p["hostname"]
        )
        if match.casefold() == address.casefold():
            event.update(
                host_id=key,
                criticality_tier=p["criticality_tier"],
                profile_stale=False,
                profile_fetched=ctx["fetched"],
            )


def contact(db, source, **counters):
    # contact(): update feed last-seen counters — بيحدّث عدّادات آخر ظهور للفيد
    old = db.get("feed_contact", source) or {}
    db.put("feed_contact", source, dict(old, at=now(), **counters), True)


PRUNE_EVERY = 500
arrivals = Counter()


def trim(db, source):
    # trim(): prune old events for a source — بيمسح الأحداث القديمة للمصدر
    db.prune("events", source, int(os.getenv("EVENT_KEEP", "20000")))


@app.post("/api/v1/heartbeat")
def heartbeat(row: dict, actor=Depends(authenticate)):
    """Collector counters. Lets a feed with no in-scope traffic be told apart from a dead one."""
    # heartbeat(): collector counters endpoint — نقطة عدّادات الكولكتر
    names = ("received", "stored", "out_of_scope", "rejected", "dropped")
    if set(row) != set(names) or any(
        type(v) is not int or not 0 <= v < 2**53 for v in row.values()
    ):
        raise HTTPException(422)
    if len(sources[actor]) != 1:
        raise HTTPException(403)
    source = next(iter(sources[actor]))
    with db.transaction():
        contact(db, source, collector=row)
        trim(db, source)
    return {"ok": True}


@app.post("/api/v1/telemetry")
def ingest(request: Request, row: dict, actor=Depends(authenticate)):
    # ingest(): validate, store and detect on event — بيتأكد ويخزّن ويكشف على الحدث
    try:
        event = canonical(row, actor)
    except (KeyError, ValueError, TypeError, OverflowError):
        with db.transaction():
            db.put(
                "quarantine",
                hashlib.sha256(encode(row).encode()).hexdigest(),
                dict(actor=actor, at=now(), payload=row),
            )
        return Response(status_code=422)
    tags = {
        k: request.headers[k]
        for k in ("X-Exercise-Run-ID", "X-Attack-Stage")
        if k in request.headers
    }
    if tags and (len(tags) != 2 or not all(0 < len(v) <= 128 for v in tags.values())):
        raise HTTPException(422)
    key = event["event_id"]
    with db.transaction():
        if db.get("events", key):
            if tags and db.get("tags", key) != tags:
                raise HTTPException(409)
            return {"event_id": key}
    enrich(event)
    with db.transaction():
        if db.get("events", key):
            if tags and db.get("tags", key) != tags:
                raise HTTPException(409)
            return {"event_id": key}
        db.put("events", key, event)
        if tags:
            db.put("tags", key, tags)
        from .lab_detection import detect

        detect(db, event)
        contact(db, event["source"])
        # Host feeds send no heartbeat, so they are trimmed here.
        arrivals[event["source"]] += 1
        if arrivals[event["source"]] % PRUNE_EVERY == 0:
            trim(db, event["source"])
        return Response(
            content=encode({"event_id": key}),
            status_code=201,
            media_type="application/json",
        )
