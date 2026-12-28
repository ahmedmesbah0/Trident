import asyncio
import hmac
import os
import secrets
from contextlib import asynccontextmanager

from fastapi import Body, Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.security import HTTPBasic
from jinja2 import Environment, FileSystemLoader

from . import containment, rehearsal, triage, usage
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
pages = Environment(loader=FileSystemLoader("blue"), autoescape=True)
page = pages.get_template("index.html")

# A Basic-auth logout page. Browsers cache Basic credentials, so we overwrite the
# cached credential with a deliberately wrong one (an XHR to a protected path with
# bad credentials), which forces the browser to re-prompt on the next visit.
LOGOUT_HTML = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Signed out \u00b7 TRIDENT Blue</title>
<style>body{font:16px/1.5 system-ui,"Segoe UI",sans-serif;background:#0b0e14;color:#e2e8f0;display:grid;place-items:center;min-height:100vh;margin:0}
.card{background:#121822;border:1px solid #1f2733;border-radius:14px;padding:32px 36px;max-width:430px;text-align:center}
h1{font-size:20px;margin:0 0 8px}p{color:#aab2c0;margin:6px 0 20px}
a.btn{display:inline-block;background:#2d6cdf;color:#fff;text-decoration:none;padding:10px 18px;border-radius:9px;font-weight:600}</style></head>
<body><div class="card"><h1 id="h">Signing you out\u2026</h1>
<p id="p">Clearing your session from this browser.</p>
<a id="back" class="btn" href="/telemetry" style="display:none">Log in again</a></div>
<script>
(function(){
  function done(){document.getElementById('h').textContent='You are signed out';
    document.getElementById('p').textContent='Your credentials have been cleared from this browser.';
    document.getElementById('back').style.display='inline-block';}
  try{var x=new XMLHttpRequest();
    x.open('GET','/telemetry',true,'logout',''+Date.now());
    x.onreadystatechange=function(){if(x.readyState===4)done();};
    x.onerror=done;x.ontimeout=done;x.timeout=4000;x.send();
  }catch(e){done();}
  setTimeout(done,4500);
})();
</script></body></html>"""


@app.get("/logout", response_class=HTMLResponse)
def logout():
    # logout(): clear the cached Basic-auth credential and offer re-login — بيمسح تسجيل الدخول المخزّن في المتصفّح
    return HTMLResponse(LOGOUT_HTML, headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})


@app.middleware("http")
async def separate_modes(request, call_next):
    # separate_modes(): gate allowed paths per lab/fixture mode — بيفصل المسارات المسموحة حسب وضع اللاب
    if LAB:
        path = request.url.path
        if path == "/":
            return RedirectResponse("/telemetry", 303)
        if path not in (
            "/admin",
            "/admin/report",
            "/admin/budget",
            "/telemetry",
            "/logout",
            "/api/v1/findings",
        ) and not path.startswith(("/incident/", "/containment/")):
            from fastapi.responses import Response

            return Response(status_code=404)
    return await call_next(request)


def password(role):
    # password(): derive a role's HMAC password — بيشتق كلمة سر لكل دور
    return hmac.digest(secret.encode(), role.encode(), "sha256").hex()[:24]


def allow(*roles):
    # allow(): build an auth dependency for these roles — بيبني حارس صلاحيات للأدوار دي
    def check(c=Depends(HTTPBasic())):
        # check(): verify basic-auth user and role — بيتأكد من اليوزر والدور في المصادقة
        if c.username not in identities[1:] + ["collector"] or not hmac.compare_digest(
            password(c.username), c.password
        ):
            raise HTTPException(401, headers={"WWW-Authenticate": "Basic"})
        if c.username not in roles:
            raise HTTPException(403)
        return c.username

    return check


RIGHTS = {  # shown to the administrator. The checks themselves are the allow() calls below
    "analyst": "Reads events and cases, reviews them, asks for containment and AI briefs",
    "approver": "Signs or refuses containment, pauses the automatic tier. Cannot ask for an action",
    "admin": "Reads the audit log, feed health and AI cost, sets the token limit. Sees no events and signs nothing",
    "red": "Sends findings to the API only. The Red Team has its own workspace",
    "grc": "Reads asset profiles and sends incidents to the API only. The CISO and the risk owner work in the GRC console",
}


@app.get("/admin/report")
def admin_report(actor=Depends(allow("admin"))):
    """The administrator view as data. It holds no event and no account name of a case."""
    # admin_report(): the admin view as data, no case content — بيرجّع بيانات لوحة الأدمن من غير محتوى الحالات
    with db.transaction():
        contacts = {f: db.get("feed_contact", f) for f in sorted(db.tally("events", "source"))} if LAB else {}
        return dict(
            ai=usage.summary(db),
            feeds={f: c["at"] if c else None for f, c in contacts.items()},
            audit=len(db.all("audit")),
            quarantine=len(db.all("quarantine")),
        )


@app.get("/admin", response_class=HTMLResponse)
def admin(who: str = "", actor=Depends(allow("admin"))):
    # admin(): render the admin HTML page — بيعرض صفحة الإدارة
    report = admin_report(actor)
    with db.transaction():
        log = sorted(db.all("audit"), key=lambda r: r["at"], reverse=True)
    names = sorted({str(r.get("actor")) for r in log})
    log = [r for r in log if not who or str(r.get("actor")) == who]
    html = pages.get_template("admin.html").render(
        actor=actor, report=report, log=log[:100], matching=len(log), names=names, who=who, rights=RIGHTS, local=sorted(LOCAL_ONLY),
        provider=os.getenv("AI_PROVIDER", "openrouter"), csrf=password("csrf" + actor), stamp=now(),
    )
    return HTMLResponse(html, headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})


@app.post("/admin/budget")
def budget(tokens: int = Form(ge=0, le=10_000_000), csrf: str = Form(), actor=Depends(allow("admin"))):
    # budget(): set the daily AI token limit — بيحدّد حد التوكنز اليومي للذكاء الاصطناعي
    if not hmac.compare_digest(password("csrf" + actor), csrf):
        raise HTTPException(403)
    with db.transaction():
        db.put("switch", "ai_budget", dict(tokens=tokens, by=actor, at=now()), True)
        db.log(actor=actor, ai_daily_tokens=tokens)
    return RedirectResponse("/admin", 303)


@app.get("/", response_class=HTMLResponse)
@app.get("/queue", response_class=HTMLResponse)
@app.get("/alert/{key}", response_class=HTMLResponse)
def inbox(request: Request, key: str = "", actor=Depends(allow("analyst", "approver"))):
    # inbox(): render the analyst queue and open cases — بيعرض طابور المحلّل والحالات المفتوحة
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
    # tick(): one background maintenance pass — دورة صيانة واحدة في الخلفية
    with db.transaction():
        rehearsal.refresh(db)
        reconcile(db)
        flush(db)


async def worker():
    # worker(): loop running tick every couple of seconds — بيلفّ وينفّذ tick كل ثانيتين
    while True:
        await asyncio.sleep(2)
        await asyncio.to_thread(tick)


@asynccontextmanager
async def lifespan(app):
    # lifespan(): app startup/shutdown and worker task — بيدير تشغيل التطبيق وإيقافه ومهمة الخلفية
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
    # profile(): return a GRC asset profile — بيرجّع بيانات الأصل لخدمة الحوكمة
    if asset_id not in assets:
        raise HTTPException(404)
    return assets[asset_id]


@app.post("/api/v1/findings")
def findings(data: dict = Body(), actor=Depends(allow("red"))):
    # findings(): accept red-team findings over the API — بيستقبل نتائج الفريق الأحمر من واجهة الخدمة
    with db.transaction():
        return JSONResponse({}, status_code=receive(db, data, lab=LAB))


@app.post("/api/v1/incidents")
def incidents(data: dict = Body(), actor=Depends(allow("grc"))):
    # incidents(): accept GRC incidents over the API — بيستقبل حوادث الحوكمة من واجهة الخدمة
    with db.transaction():
        return JSONResponse({}, status_code=accept(db, data, True))


@app.post("/decision/{key}/{vote}")
def decision(key: str, vote: str, csrf: str = Form(), actor=Depends(allow("approver"))):
    # decision(): approver approves or denies an alert and executes — المعتمِد بيوافق أو يرفض التنبيه وبينفّذ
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
    # generate(): produce an AI summary for an alert — بيطلب ملخّص ذكاء اصطناعي للتنبيه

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
    result = metered("Fixture summary", key, "/summary", payload)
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
    # telemetry(): save collector observations — بيخزّن القراءات اللي وصلت من المجمّع
    with db.transaction():
        return save(db, rows)


def cases():
    # cases(): live cases newest first — بيرجّع الحالات الحيّة من الأحدث للأقدم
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
    # live(): render the telemetry dashboard or one incident — بيرسم صفحة التيليمتري أو الحادثة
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
            note=triage.brief(case) if case else None,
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
    # review(): record an analyst case-state decision — بيسجّل قرار المحلّل على حالة القضية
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
        if LAB:
            containment.report(db, case)
    return RedirectResponse("/incident/" + key, 303)


def containable(case):
    """What the case page needs to offer a containment request."""
    # containable(): what the case page offers for containment — بيحضّر اللي صفحة الحالة محتاجاه عشان الاحتواء
    targets = containment.inventory()
    key = containment.target_of(case, targets)
    if not key:
        return None
    return dict(
        targets[key],
        techniques=containment.TECHNIQUES,
        intents={k: containment.INTENTS[k][2] for k in targets[key]["can"] or ["block_ip"]},
        account=containment.account_of(case),
        requests=[r for r in db.all(containment.KIND) if r["case"] == case["id"]],
    )


def grc_profile(asset):
    """Fresh GRC context at decision time. Any failure leaves it stale, which holds the action."""
    # grc_profile(): fetch fresh GRC context at decision time — بيجيب سياق الـ GRC لحظة القرار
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
    intent: str = Form("block_ip"),
    csrf: str = Form(),
    actor=Depends(allow("analyst")),
):
    # contain(): analyst requests a containment action on a case — المحلّل بيطلب إجراء احتواء على الحالة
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
            containment.request(db, case, technique, ttl, actor, context, targets, intent)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    except RuntimeError as exc:
        raise HTTPException(409, str(exc)) from None
    return RedirectResponse("/telemetry?view=response", 303)


@app.post("/containment/automatic/{switch}")
def automatic_switch(switch: str, csrf: str = Form(), actor=Depends(allow("approver"))):
    """Stops or allows the automatic tier. Running actions end by themselves or with Release."""
    # automatic_switch(): pause or resume the automatic tier — بيوقّف أو بيشغّل الرد الأوتوماتيك
    if not hmac.compare_digest(password("csrf" + actor), csrf) or switch not in ("pause", "resume"):
        raise HTTPException(403)
    with db.transaction():
        db.put("switch", "automatic", dict(paused=switch == "pause", by=actor, at=now()), True)
        db.log(actor=actor, automatic_response=switch)
    return RedirectResponse("/telemetry?view=response", 303)


@app.post("/containment/{key}/{vote}")
def containment_vote(
    key: str, vote: str, csrf: str = Form(), actor=Depends(allow("analyst", "approver"))
):
    # containment_vote(): release, approve or deny a containment — بيرفع أو يوافق أو يرفض الاحتواء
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
    # lab(): render the rehearsal lab page — بيرسم صفحة بروفة اللاب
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
    # run_lab(): authorize and dispatch a lab drill — بياخد تصريح ويطلق تمرين اللاب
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
    # stays_local(): does the case touch a local-only source — بيشوف لو الحالة فيها مصدر ممنوع يخرج اللاب
    # A correlated case carries the source of its last event only, so every evidence item is checked.
    return not LOCAL_ONLY.isdisjoint({case["source"]} | {e.get("source") for e in case["evidence"]})


def metered(module, case, path, payload):
    """One AI call inside the daily token limit. What it used is stored, whatever came back."""
    # metered(): one AI call within the daily token budget — نداء ذكاء اصطناعي واحد في حدود التوكنز اليومية
    with db.transaction():
        if not usage.allowed(db):
            result = dict(error="The daily AI token limit is reached. The local explanation stays valid.", outcome="over the limit")
            usage.add(db, module, result, case)
            return result
    result = router_note(payload, path)
    with db.transaction():
        usage.add(db, module, result, case)
    return result


def router_note(payload, path="/brief"):
    # router_note(): call the AI router, fall back locally on failure — بينادي راوتر الذكاء الاصطناعي ويرجع محلّي لو فشل
    import httpx

    try:
        with httpx.Client(trust_env=False) as client:
            answer = client.post(os.getenv("ROUTER_URL", "http://router:8000") + path, json=payload, timeout=float(os.getenv("ROUTER_TIMEOUT", "25")))
            if answer.status_code == 503:
                detail = answer.json().get("detail")
                spent = detail if isinstance(detail, dict) else {}
                result = {
                    "error": "No validated provider response. Using the local explanation.",
                    "tokens": spent.get("tokens"),
                    "ms": spent.get("ms"),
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
    # summarize_incident(): AI brief for a live case — بيطلب ملخّص ذكاء اصطناعي لحالة حيّة
    if consent != "counts-technique-tier" or not hmac.compare_digest(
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
        payload = triage.subject(case)
    result = metered("Incident brief", key, "/brief", payload)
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
