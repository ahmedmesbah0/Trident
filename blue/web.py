import asyncio
import hmac
import os
import secrets
from contextlib import asynccontextmanager

from fastapi import Body, Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.security import HTTPBasic
from jinja2 import Environment, FileSystemLoader

from . import containment, rehearsal
from .drivers import execute, reconcile
from .export import publish
from .findings import receive
from .incidents import accept, flush
from .lab import assets, identities
from .live import analyze
from .pipeline import demo
from .policy import sign
from .profiles import lookup
from .store import Store, now
from .telemetry import Observation, save

LAB = os.getenv("MODE") == "lab"
if not LAB and os.getenv("MODE", "fixture") != "fixture":
    raise RuntimeError("Only fixture drivers enabled")
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
db = Store()
RECENT = int(os.getenv("DASHBOARD_ROWS", "2000"))
secret = os.environ.get("BLUE_SECRET") or secrets.token_hex(32)
page = Environment(loader=FileSystemLoader("blue"), autoescape=True).get_template(
    "index.html"
)


@app.middleware("http")
async def separate_modes(request, call_next):
    if LAB:
        path = request.url.path
        if path == "/":
            return RedirectResponse("/telemetry", 303)
        if path not in (
            "/admin",
            "/telemetry",
            "/api/v1/findings",
        ) and not path.startswith(("/incident/", "/containment/")):
            from fastapi.responses import Response

            return Response(status_code=404)
    return await call_next(request)


def password(role):
    return hmac.digest(secret.encode(), role.encode(), "sha256").hex()[:24]


def allow(*roles):
    def check(c=Depends(HTTPBasic())):
        if c.username not in identities[1:] + ["collector"] or not hmac.compare_digest(
            password(c.username), c.password
        ):
            raise HTTPException(401, headers={"WWW-Authenticate": "Basic"})
        if c.username not in roles:
            raise HTTPException(403)
        return c.username

    return check


@app.get("/admin")
def admin(actor=Depends(allow("admin"))):
    with db.transaction():
        return {"audit": len(db.all("audit"))}


@app.get("/", response_class=HTMLResponse)
@app.get("/queue", response_class=HTMLResponse)
@app.get("/alert/{key}", response_class=HTMLResponse)
def inbox(request: Request, key: str = "", actor=Depends(allow("analyst", "approver"))):
    with db.transaction():
        alerts = db.all("alerts")
        if request.url.path == "/queue":
            alerts = [a for a in alerts if a["state"] == "approval"]
        # Preserve historical decisions and display a current score alongside them.
        from .baseline import scores
        from .events import features

        if alerts:
            for a, current in zip(
                alerts, scores([features(item["events"]) for item in alerts])
            ):
                a["current_score"] = current
        return page.render(
            actor=actor,
            alerts=alerts,
            cases=cases() if request.url.path == "/" else [],
            receipt=db.get("actions", key) or {},
            detail=db.get("alerts", key),
            outbox=db.all("outbox"),
            csrf=password("csrf" + actor),
        )


def tick():
    with db.transaction():
        rehearsal.refresh(db)
        reconcile(db)
        flush(db)


async def worker():
    while True:
        await asyncio.sleep(2)
        await asyncio.to_thread(tick)


@asynccontextmanager
async def lifespan(app):
    if LAB:
        yield
        return
    with db.transaction():
        demo(db)
        analyze(db, db.all("observations"))
    task = asyncio.create_task(worker())
    try:
        yield
    finally:
        task.cancel()


app.router.lifespan_context = lifespan


@app.get("/api/v1/assets/profile")
def profile(asset_id: str, actor=Depends(allow("grc"))):
    if asset_id not in assets:
        raise HTTPException(404)
    return assets[asset_id]


@app.post("/api/v1/findings")
def findings(data: dict = Body(), actor=Depends(allow("red"))):
    with db.transaction():
        return JSONResponse({}, status_code=receive(db, data, lab=LAB))


@app.post("/api/v1/incidents")
def incidents(data: dict = Body(), actor=Depends(allow("grc"))):
    with db.transaction():
        return JSONResponse({}, status_code=accept(db, data, True))


@app.post("/decision/{key}/{vote}")
def decision(key: str, vote: str, csrf: str = Form(), actor=Depends(allow("approver"))):
    if not hmac.compare_digest(password("csrf" + actor), csrf) or vote not in (
        "approve",
        "deny",
    ):
        raise HTTPException(403)
    with db.transaction():
        a = db.get("alerts", key)
        if not a or a["state"] != "approval":
            raise HTTPException(409)
        a["context"] = lookup(a["target"])
        a["state"] = (
            "denied"
            if vote == "deny"
            else execute(db, a, secret, sign(a, actor, secret), threshold=1)
        )
        a["reason"] = "Fixture decision by " + actor
        db.log(actor=actor, alert=key, vote=vote, state=a["state"])
        db.put("alerts", key, a, True)
        publish(db, a, a["state"])
    return RedirectResponse("/alert/" + key, 303)


@app.post("/summary/{key}")
def generate(key: str, csrf: str = Form(), actor=Depends(allow("analyst", "approver"))):

    from .events import features

    if not hmac.compare_digest(password("csrf" + actor), csrf):
        raise HTTPException(403)
    with db.transaction():
        a = db.get("alerts", key)
        if not a:
            raise HTTPException(404)
        if a.get("ai", {}).get("suggestion"):
            return RedirectResponse("/alert/" + key, 303)
        payload = dict(
            technique=a["technique"],
            count=len(a["events"]),
            features=features(a["events"]),
        )
    result = router_note(payload)
    with db.transaction():
        a = db.get("alerts", key)
        a["ai"] = result
        db.put("alerts", key, a, True)
        db.log(actor=actor, alert=key, summary=result.get("model", "fallback"))
    return RedirectResponse("/alert/" + key, 303)


@app.post("/api/v1/telemetry")
def telemetry(
    rows: list[Observation] = Body(min_length=1, max_length=500),
    actor=Depends(allow("collector")),
):
    with db.transaction():
        return save(db, rows)


def cases():
    return sorted(db.all("live_cases"), key=lambda c: c["latest"], reverse=True)


@app.get("/telemetry", response_class=HTMLResponse)
@app.get("/incident/{key}", response_class=HTMLResponse)
def live(
    key: str = "",
    actor=Depends(allow("analyst", "approver")),
    view: str = "overview",
    q: str = "",
    source: str = "",
    kind: str = "",
    span: int = 30,
    offset: int = 0,
):
    from .events import instant

    with db.transaction():
        # Newest rows of each source, so a busy firewall cannot push out a quiet host.
        rows = (
            [
                r
                for name in db.tally("events", "source")
                for r in db.recent("events", source=name, limit=RECENT)
            ]
            if LAB
            else db.all("observations")
        )
        case = db.get("live_cases", key) if key else None
        if key and not case:
            raise HTTPException(404)
        if LAB and not case:
            from .overview import dashboard

            return HTMLResponse(
                dashboard(
                    db,
                    actor,
                    rows,
                    cases(),
                    view,
                    q[:128],
                    source[:64],
                    kind[:64],
                    span,
                    offset,
                    csrf=password("csrf" + actor),
                ),
                headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
            )
        feeds = db.all("feed_scores")
        for feed in feeds:
            contact = db.get("feed_contact", feed["source"])
            feed["contact"] = (
                "Awaiting collector"
                if not contact
                else (
                    "Recent upload"
                    if (instant(now()) - instant(contact["at"])).total_seconds() < 150
                    else "Degraded visibility"
                    if LAB
                    else "No recent upload"
                )
            )
        return page.render(
            actor=actor,
            live=True,
            lab_mode=LAB,
            feeds=feeds,
            cases=cases(),
            case=case,
            csrf=password("csrf" + actor),
            stays_local=stays_local,
            contain=containable(case) if LAB and case else None,
            recent=sorted(
                rows, key=lambda r: instant(r["timestamp_utc"]), reverse=True
            )[:50],
        )


@app.post("/incident/{key}/review")
def review(
    key: str,
    revision: int = Form(),
    decision: str = Form(),
    csrf: str = Form(),
    actor=Depends(allow("analyst", "approver")),
):
    if not hmac.compare_digest(password("csrf" + actor), csrf) or decision not in (
        "investigating",
        "benign",
        "resolved",
    ):
        raise HTTPException(403)
    with db.transaction():
        case = db.get("live_cases", key)
        if not case:
            raise HTTPException(404)
        if case["revision"] != revision or case["state"] in ("benign", "resolved"):
            raise HTTPException(409)
        case.update(state=decision, revision=revision + 1)
        db.put("live_cases", key, case, True)
        db.log(actor=actor, live_case=key, decision=decision, revision=case["revision"])
    return RedirectResponse("/incident/" + key, 303)


def containable(case):
    """What the case page needs to offer a containment request."""
    targets = containment.inventory()
    key = containment.target_of(case, targets)
    if not key:
        return None
    return dict(
        targets[key],
        techniques=containment.TECHNIQUES,
        requests=[r for r in db.all(containment.KIND) if r["case"] == case["id"]],
    )


def grc_profile(asset):
    """Fresh GRC context at decision time. Any failure leaves it stale, which holds the action."""
    import httpx

    url = os.getenv("GRC_URL", "")
    if not url.startswith("https://"):
        return dict(profile=None, fetched=now(), source="HTTP", error="GRC not configured")
    with httpx.Client(
        base_url=url,
        headers={"Authorization": "Bearer " + os.getenv("GRC_TOKEN", "")},
        trust_env=False,
        verify=os.getenv("GRC_CA") or True,
    ) as client:
        return lookup(asset, client)


@app.post("/incident/{key}/contain")
def contain(
    key: str,
    revision: int = Form(),
    technique: str = Form(),
    ttl: int = Form(),
    csrf: str = Form(),
    actor=Depends(allow("analyst")),
):
    if not hmac.compare_digest(password("csrf" + actor), csrf):
        raise HTTPException(403)
    targets = containment.inventory()
    with db.transaction():
        case = db.get("live_cases", key)
    if not case:
        raise HTTPException(404)
    asset = containment.target_of(case, targets)
    context = grc_profile(asset) if asset else None
    try:
        with db.transaction():
            case = db.get("live_cases", key)
            if case["revision"] != revision:
                raise HTTPException(409)
            containment.request(db, case, technique, ttl, actor, context, targets)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    except RuntimeError as exc:
        raise HTTPException(409, str(exc)) from None
    return RedirectResponse("/telemetry?view=response", 303)


@app.post("/containment/{key}/{vote}")
def containment_vote(
    key: str, vote: str, csrf: str = Form(), actor=Depends(allow("analyst", "approver"))
):
    if not hmac.compare_digest(password("csrf" + actor), csrf):
        raise HTTPException(403)
    try:
        with db.transaction():
            if vote == "release":
                containment.release(db, key, actor)
            elif vote in ("approve", "deny") and actor == "approver":
                containment.decide(db, key, vote, actor, secret)
            else:
                raise HTTPException(403)
    except PermissionError:
        raise HTTPException(403) from None
    except RuntimeError as exc:
        raise HTTPException(409, str(exc)) from None
    return RedirectResponse("/telemetry?view=response", 303)


@app.get("/lab", response_class=HTMLResponse)
def lab(actor=Depends(allow("analyst", "approver"))):
    with db.transaction():
        rehearsal.refresh(db)
        return page.render(
            lab=True,
            actor=actor,
            ready=rehearsal.ready(),
            trials=sorted(db.all("trials"), key=lambda r: r["at"], reverse=True),
            tickets={a: rehearsal.ticket(secret, a) for a in ("block", "isolate")}
            if actor == "approver"
            else {},
        )


@app.post("/lab/{action}")
def run_lab(action: str, ticket: str = Form(), actor=Depends(allow("approver"))):
    with db.transaction():
        if not rehearsal.authorize(db, secret, action, ticket, actor):
            raise HTTPException(403)
        if not rehearsal.ready() or any(
            t["state"] == "queued" for t in db.all("trials")
        ):
            raise HTTPException(409)
        job = rehearsal.enqueue(db, action, actor)
    try:
        rehearsal.dispatch(job)
    except OSError:
        raise HTTPException(
            503, "Lab unavailable. Check the receipt before retrying."
        ) from None
    return RedirectResponse("/lab", 303)


LOCAL_ONLY = {"FortiGate"}  # production device: not even counts leave the lab


def stays_local(case):
    # A correlated case carries the source of its last event only, so every evidence item is checked.
    return not LOCAL_ONLY.isdisjoint({case["source"]} | {e.get("source") for e in case["evidence"]})


def router_note(payload):
    import httpx

    try:
        with httpx.Client(trust_env=False) as client:
            answer = client.post(os.getenv("ROUTER_URL", "http://router:8000") + "/summary", json=payload, timeout=float(os.getenv("ROUTER_TIMEOUT", "25")))
            if answer.status_code == 503:
                result = {
                    "error": "No validated provider response. Using the local explanation."
                }
            else:
                result = answer.raise_for_status().json()
    except (httpx.HTTPError, ValueError):
        result = {
            "error": "AI broker unavailable or citations incomplete. Local evidence retained."
        }
    return result


@app.post("/incident/{key}/summary")
def summarize_incident(
    key: str,
    revision: int = Form(),
    consent: str = Form(),
    csrf: str = Form(),
    actor=Depends(allow("analyst", "approver")),
):
    if consent != "counts-only" or not hmac.compare_digest(
        password("csrf" + actor), csrf
    ):
        raise HTTPException(403)
    with db.transaction():
        case = db.get("live_cases", key)
        if not case:
            raise HTTPException(404)
        if stays_local(case):
            raise HTTPException(403, "Production firewall data stays in the lab")
        if case["revision"] != revision:
            raise HTTPException(409)
        if case.get("ai", {}).get("suggestion"):
            return RedirectResponse("/incident/" + key, 303)
        metrics = case["metrics"]
        payload = dict(
            live_counts=True,
            count=1,
            technique="unknown",
            features=[
                metrics[k] for k in ("events", "failures", "denials", "sessions")
            ],
        )
    result = router_note(payload)
    with db.transaction():
        case = db.get("live_cases", key)
        if case["revision"] != revision:
            raise HTTPException(409)
        case["ai"] = result
        db.put("live_cases", key, case, True)
        db.log(
            actor=actor,
            live_case=key,
            revision=revision,
            summary=result.get("model", "fallback"),
        )
    return RedirectResponse("/incident/" + key, 303)
