import asyncio
import hmac
import os
import secrets
from contextlib import asynccontextmanager

from fastapi import Body, Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.security import HTTPBasic
from jinja2 import Environment, FileSystemLoader

from .drivers import execute, reconcile
from .export import publish
from .findings import receive
from .incidents import accept, flush
from .lab import assets, identities
from .pipeline import demo
from .policy import sign
from .profiles import lookup
from .store import Store

if os.getenv("MODE", "fixture") != "fixture":
    raise RuntimeError("Only fixture drivers enabled")
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
db = Store()
secret = os.environ.get("BLUE_SECRET") or secrets.token_hex(32)
page = Environment(loader=FileSystemLoader("blue"), autoescape=True).get_template(
    "index.html"
)


def password(role):
    return hmac.digest(secret.encode(), role.encode(), "sha256").hex()[:24]


def allow(*roles):
    def check(c=Depends(HTTPBasic())):
        if c.username not in identities[1:] or not hmac.compare_digest(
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
        return page.render(
            actor=actor,
            alerts=alerts,
            receipt=db.get("actions", key) or {},
            detail=db.get("alerts", key),
            outbox=db.all("outbox"),
            csrf=password("csrf" + actor),
        )


def tick():
    with db.transaction():
        reconcile(db)
        flush(db)


async def worker():
    while True:
        await asyncio.sleep(2)
        await asyncio.to_thread(tick)


@asynccontextmanager
async def lifespan(app):
    with db.transaction():
        demo(db)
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
        return JSONResponse({}, status_code=receive(db, data))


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
