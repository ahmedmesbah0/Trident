# واجهة الـ GRC (API): بتستقبل فايندنجز من الريد وحوادث من البلو، بتتأكد منها بالعقود، وبتسجّلها كإيصالات.
import json
import os
import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

import psycopg
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
import console
import sarif
import compliance
import operations
import assist
from jsonschema import Draft202012Validator
from psycopg.types.json import Jsonb

assets = json.loads(Path("assets.json").read_text())
schemas = {p.stem: json.loads(p.read_text()) for p in Path("contracts").glob("*.json")}
tokens = {role: os.environ[role + "_TOKEN"] for role in ("BLUE", "RED")}
if len(set(tokens.values())) != 2 or any(len(t) < 32 for t in tokens.values()):
    raise RuntimeError("Distinct service credentials required")


def require(*roles):
    # require(): auth dependency — بيعمل تبعية تتأكد من توكن الخدمة للأدوار
    def check(authorization: str = Header("")):
        # check(): compare token — بيقارن التوكن بتوكن كل دور ويرجّع الدور أو يرفض
        for role in roles:
            if secrets.compare_digest(authorization.encode(), ("Bearer " + tokens[role]).encode()):
                return role
        raise HTTPException(401, "Service credential required")
    return check


@asynccontextmanager
async def lifespan(app):
    # lifespan(): startup — بيتحقّق من الأصول ويهيّئ الجداول والموديولات عند الإقلاع
    for key, asset in assets.items():
        Draft202012Validator(schemas["profile"]).validate(asset)
        if key != asset["asset_id"]:
            raise ValueError("Invalid asset index")
    with psycopg.connect() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS receipts (
            source text, event_id text, revision bigint, payload jsonb NOT NULL,
            received_at timestamptz DEFAULT now(), PRIMARY KEY(source,event_id,revision))""")
    console.init(assets)
    compliance.init()
    assist.init()
    operations.init()
    yield


app = FastAPI(title="TRIDENT GRC exchange pilot", version="1.0", lifespan=lifespan)
app.include_router(console.router)
app.include_router(compliance.router)
app.include_router(operations.router)
app.include_router(assist.router)


@app.get("/health")
def health():
    # health(): healthcheck — بيتأكد إن قاعدة البيانات شغالة
    with psycopg.connect(connect_timeout=2) as db:
        db.execute("SELECT 1")
    return {"ready": True}


@app.get("/api/v1/assets/profile", dependencies=[Depends(require("BLUE", "RED"))],
         responses={200: {"content": {"application/json": {"schema": schemas["profile"]}}}})
def profile(asset_id: str):
    # profile(): asset profile — بيرجّع بروفايل الأصل المطلوب
    if asset_id not in assets:
        raise HTTPException(404, "Unknown asset")
    return assets[asset_id]


def validate(kind, payload):
    # validate(): contract check — بيتأكد إن الـ payload مطابق للعقد والأصل معروف والتوقيتات صح
    if not Draft202012Validator(schemas[kind]).is_valid(payload):
        raise HTTPException(422, "Invalid " + kind)
    if payload["target_asset"] not in assets:
        raise HTTPException(422, "Unknown asset")
    if kind == "finding":
        order = [s["order"] for s in payload["chain_steps"]]
        if order != sorted(set(order)) or not payload["verified_poc"].strip():
            raise HTTPException(422, "Invalid evidence or chain")
        return
    try:
        times = []
        for name in ("started_at", "detected_at", "contained_at", "recovered_at"):
            value = payload[name]
            dt = datetime.fromisoformat(value) if value is not None else None
            if dt and not dt.tzinfo:
                raise ValueError
            times.append(dt.astimezone(timezone.utc) if dt else None)
        known = [t for t in times if t]
        if known != sorted(known):
            raise ValueError
        for name, i, j in (("mttd_sec", 0, 1), ("mttc_sec", 1, 2), ("mttr_sec", 1, 3)):
            a, b = times[i], times[j]
            if payload[name] != ((b - a).total_seconds() if a and b else None):
                raise ValueError
    except (ValueError, OverflowError):
        raise HTTPException(422, "Invalid timeline or metrics")


def _store(source, event, revision, payload):
    # _store(): persist receipt — بيخزّن الإيصال ويتعامل مع التكرار والتعارض
    if not event.strip() or len(event.encode()) > 512 or revision > 2**63 - 1:
        raise HTTPException(422, "Invalid event key")
    key = (source, event, revision)
    try:
        with psycopg.connect() as db:
            db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", (source + event,))
            previous = db.execute(
                "SELECT revision,payload FROM receipts WHERE source=%s AND event_id=%s ORDER BY revision DESC LIMIT 1",
                key[:2]).fetchone()
            if previous and revision <= previous[0]:
                old = db.execute("SELECT payload FROM receipts WHERE source=%s AND event_id=%s AND revision=%s", key).fetchone()
                if old and old[0] == payload:
                    return {"status": "duplicate"}
                raise HTTPException(409, "Stale or conflicting event")
            if previous and any(previous[1][f] != payload[f] for f in ("exercise_run_id", "target_asset")):
                raise HTTPException(409, "Incident identity changed")
            db.execute("INSERT INTO receipts(source,event_id,revision,payload) VALUES (%s,%s,%s,%s)", (*key, Jsonb(payload)))
    except (psycopg.DataError, ValueError, OverflowError):
        raise HTTPException(422, "Invalid event data")
    except psycopg.OperationalError:
        raise HTTPException(503, "Storage unavailable")
    return JSONResponse({"status": "received"}, status_code=201)


def store(source, event, revision, payload):
    # store(): store and recompute — بيخزّن الإيصال ويعيد حساب الدرجات بعده
    result = _store(source, event, revision, payload)
    if getattr(result, "status_code", 0) == 201:
        try:
            console.recompute("integration:" + source.lower())
        except psycopg.Error:
            pass  # the receipt is the source of truth; scores are rebuilt on the next read
    return result


def contract(kind):
    # contract(): openapi body — بيرجّع وصف جسم الطلب من مواصفات الواجهة
    return {"requestBody": {"content": {"application/json": {"schema": schemas[kind]}}}}


@app.post("/api/v1/findings", openapi_extra=contract("finding"), responses={201: {"description": "Received"}})
def findings(payload: dict, role=Depends(require("RED"))):
    # findings(): red findings — بيستقبل فايندنجز الريد سواء SARIF أو عادية ويخزّنها
    if sarif.is_sarif(payload):
        try:
            items = sarif.convert(payload)
        except ValueError as e:
            raise HTTPException(422, "Invalid SARIF: " + str(e))
        for item in items:
            validate("finding", item)
        results = [store(role, item["finding_id"], 1, item) for item in items]
        new = sum(getattr(r, "status_code", 0) == 201 for r in results)
        return JSONResponse({"status": "received" if new else "duplicate", "format": "sarif-2.1.0", "results": len(items), "new": new},
                            status_code=201 if new else 200)
    validate("finding", payload)
    return store(role, payload["finding_id"], 1, payload)


@app.post("/api/v1/incidents", openapi_extra=contract("incident"), responses={201: {"description": "Received"}})
def incidents(payload: dict, role=Depends(require("BLUE"))):
    # incidents(): blue incidents — بيستقبل حوادث البلو ويتأكد منها ويخزّنها
    validate("incident", payload)
    return store(role, payload["incident_id"], payload["revision"], payload)
