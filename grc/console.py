"""GRC analyst console: human logins, risk register, BIA, optimizer, approvals and an append-only audit chain.

Machine tokens never reach these routes and human logins never reach /api/v1. Every record carries a provenance
label. Seeded records are synthetic. Nothing here calls an LLM.
"""

import hashlib
import hmac
import json
import os
import secrets
import uuid
from datetime import date, timedelta
from pathlib import Path

import psycopg
from fastapi import APIRouter, Depends, Header, HTTPException
from fastapi.responses import HTMLResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from psycopg.types.json import Jsonb

import domain

router = APIRouter()
basic = HTTPBasic(auto_error=False)
ROLES = {"analyst": "GRC Analyst", "riskowner": "Risk Owner", "ciso": "CISO / GRC Admin", "auditor": "Read-only Auditor"}
STRATEGIES = ("mitigate", "transfer", "avoid", "accept", "policy_exception")
CISO_ONLY = ("accept", "policy_exception")  # M11-03
WAITING = "PENDING_CISO_APPROVAL"
assets = {}

RECOVERY = [  # synthetic assumptions, minutes and synthetic currency per year
    dict(id="cold", name="Cold site", rto=2880, rpo=1440, cost=5000),
    dict(id="shared", name="Shared site", rto=480, rpo=240, cost=12000),
    dict(id="warm", name="Warm site", rto=240, rpo=60, cost=20000),
    dict(id="hot", name="Hot site", rto=15, rpo=5, cost=50000),
    dict(id="mirrored", name="Mirrored site", rto=1, rpo=0, cost=90000),
]
SAFEGUARDS = [  # synthetic catalog, assumptions are examples until the owner supplies real cost data
    dict(id="S01", name="Multi-factor authentication for admin access", cost=12000, effectiveness=0.25, roles="*"),
    dict(id="S02", name="Endpoint detection and response agent", cost=30000, effectiveness=0.30, roles=["linux", "client", "dc", "api", "web"]),
    dict(id="S03", name="Network segmentation", cost=45000, effectiveness=0.25, roles="*", requires=["S06"]),
    dict(id="S04", name="Automated patching", cost=18000, effectiveness=0.20, roles=["linux", "web", "api", "client", "chatbot"]),
    dict(id="S05", name="Central log forwarding", cost=9000, effectiveness=0.10, roles="*"),
    dict(id="S06", name="Firewall policy review and hardening", cost=8000, effectiveness=0.15, roles=["fortigate", "cisco", "gateway", "management"]),
    dict(id="S07", name="Immutable backups", cost=15000, effectiveness=0.15, roles=["dc", "linux", "api", "siem", "grc"]),
    dict(id="S08", name="Basic web application filtering", cost=8000, effectiveness=0.15, roles=["web", "api", "chatbot"], excludes=["S09"]),
    dict(id="S09", name="Advanced web application firewall", cost=20000, effectiveness=0.30, roles=["web", "api", "chatbot"], excludes=["S08"]),
    dict(id="S10", name="Privileged access management", cost=35000, effectiveness=0.30, roles=["dc", "management", "siem", "grc"], requires=["S01"]),
]
SCHEMA = """
CREATE TABLE IF NOT EXISTS risks (id text PRIMARY KEY, asset_id text NOT NULL, scenario text NOT NULL,
  base_effectiveness real NOT NULL, source text NOT NULL, created_at timestamptz DEFAULT now());
CREATE TABLE IF NOT EXISTS risk_state (risk_id text PRIMARY KEY REFERENCES risks(id), likelihood int, effectiveness real,
  inherent real, residual real, assessment jsonb, causes jsonb, updated_at timestamptz DEFAULT now());
CREATE TABLE IF NOT EXISTS risk_history (id bigserial PRIMARY KEY, risk_id text, at timestamptz DEFAULT now(),
  residual_before real, residual_after real, likelihood int, causes jsonb);
CREATE TABLE IF NOT EXISTS treatments (id uuid PRIMARY KEY, risk_id text, strategy text, rationale text, requested_by text,
  status text DEFAULT 'pending', decided_by text, decided_at timestamptz, note text, created_at timestamptz DEFAULT now());
ALTER TABLE treatments ADD COLUMN IF NOT EXISTS control_id text;
ALTER TABLE treatments ADD COLUMN IF NOT EXISTS expires_on date;
UPDATE treatments SET status='PENDING_CISO_APPROVAL' WHERE status='pending' AND strategy IN ('accept','policy_exception');
CREATE TABLE IF NOT EXISTS recommendations (id uuid PRIMARY KEY, created_by text, budget numeric, result jsonb,
  status text DEFAULT 'suggested', decided_by text, decided_at timestamptz, created_at timestamptz DEFAULT now());
CREATE TABLE IF NOT EXISTS audit_events (id bigserial PRIMARY KEY, at timestamptz DEFAULT now(), actor text, role text,
  action text, subject text, detail jsonb, prev_hash text, hash text);
CREATE OR REPLACE FUNCTION audit_immutable() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'audit_events is append-only'; END $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS audit_no_change ON audit_events;
CREATE TRIGGER audit_no_change BEFORE UPDATE OR DELETE ON audit_events FOR EACH ROW EXECUTE FUNCTION audit_immutable();
"""


def init(profiles):
    # init(): load asset profiles and seed the schema — بيحمّل الأصول وبيجهّز جداول قاعدة البيانات والمخاطر
    assets.clear()
    assets.update(profiles)
    with psycopg.connect() as db:
        db.execute("SELECT pg_advisory_xact_lock(4190)")
        db.execute(SCHEMA)
        for key, a in assets.items():
            db.execute("INSERT INTO risks(id,asset_id,scenario,base_effectiveness,source) VALUES (%s,%s,%s,0.5,'synthetic seed') ON CONFLICT DO NOTHING",
                       ("R-" + key[:8], key, f"Compromise of {a['hostname']} ({a['role']})"))
    recompute("system")


def audit(db, actor, role, action, subject, detail=None):
    # audit(): append one hash-chained audit record — بيضيف سطر تدقيق مربوط بالهاش باللي قبله
    db.execute("SELECT pg_advisory_xact_lock(4191)")
    prev = db.execute("SELECT hash FROM audit_events ORDER BY id DESC LIMIT 1").fetchone()
    prev = prev[0] if prev else "genesis"
    at = db.execute("SELECT now()").fetchone()[0]
    body = json.dumps(dict(at=at.isoformat(), actor=actor, role=role, action=action, subject=subject, detail=detail or {}), sort_keys=True)
    db.execute("INSERT INTO audit_events(at,actor,role,action,subject,detail,prev_hash,hash) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
               (at, actor, role, action, subject, Jsonb(detail or {}), prev, hashlib.sha256((prev + body).encode()).hexdigest()))


def audit_chain_ok(db):
    # audit_chain_ok(): verify the audit hash chain — بيتأكد إن سلسلة الهاش بتاعة التدقيق مش متلغبطة
    prev = "genesis"
    for at, actor, role, action, subject, detail, p, h in db.execute(
            "SELECT at,actor,role,action,subject,detail,prev_hash,hash FROM audit_events ORDER BY id"):
        body = json.dumps(dict(at=at.isoformat(), actor=actor, role=role, action=action, subject=subject, detail=detail), sort_keys=True)
        if p != prev or h != hashlib.sha256((prev + body).encode()).hexdigest():
            return False
        prev = h
    return True


def recompute(actor="system"):
    """Rebuild every risk score from the stored receipts. Deterministic and safe to repeat."""
    # recompute(): rebuild every risk score from receipts — بيعيد حساب كل درجات المخاطر من الإيصالات المخزّنة
    with psycopg.connect() as db:
        db.execute("SELECT pg_advisory_xact_lock(4192)")
        findings, incidents = {}, {}
        for source, event, revision, payload in db.execute("SELECT source,event_id,revision,payload FROM receipts ORDER BY revision"):
            if source == "RED":
                findings.setdefault(payload["target_asset"], []).append(payload)
            elif source == "BLUE":
                incidents.setdefault(payload["target_asset"], {})[event] = payload  # latest revision wins
        for rid, asset_id, base in db.execute("SELECT id,asset_id,base_effectiveness FROM risks ORDER BY id").fetchall():
            tier = assets[asset_id]["criticality_tier"]
            likelihood, eff, causes = domain.policy_inputs(base, findings.get(asset_id, []), list(incidents.get(asset_id, {}).values()))
            result = domain.assess(tier, likelihood, eff)
            old = db.execute("SELECT residual FROM risk_state WHERE risk_id=%s", (rid,)).fetchone()
            db.execute("""INSERT INTO risk_state(risk_id,likelihood,effectiveness,inherent,residual,assessment,causes)
                          VALUES (%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (risk_id) DO UPDATE SET likelihood=EXCLUDED.likelihood,
                          effectiveness=EXCLUDED.effectiveness, inherent=EXCLUDED.inherent, residual=EXCLUDED.residual,
                          assessment=EXCLUDED.assessment, causes=EXCLUDED.causes, updated_at=now()""",
                       (rid, likelihood, eff, result["inherent"], result["residual"], Jsonb(result), Jsonb(causes)))
            if old is None or abs(old[0] - result["residual"]) > 1e-9:
                db.execute("INSERT INTO risk_history(risk_id,residual_before,residual_after,likelihood,causes) VALUES (%s,%s,%s,%s,%s)",
                           (rid, old[0] if old else None, result["residual"], likelihood, Jsonb(causes)))
                if old is not None:
                    audit(db, actor, "service", "risk.recalculated", rid,
                          dict(before=old[0], after=result["residual"], methodology=domain.METHOD_ID, causes=causes))


# ---- authentication -------------------------------------------------------------------------------------------

def human(*allowed):
    # human(): dependency that authenticates a human login — بيعمل ديبندنسي بيتأكد من لوجين بني آدم مش توكن
    def check(credentials: HTTPBasicCredentials = Depends(basic)):
        # check(): validate basic auth and role — بيتأكد من اليوزر والباسورد والدور المسموح
        if credentials:
            user = credentials.username.lower()
            secret = os.getenv(user.upper() + "_PASSWORD", "")
            if user in ROLES and len(secret) >= 16 and secrets.compare_digest(credentials.password.encode(), secret.encode()):
                if allowed and user not in allowed:
                    raise HTTPException(403, "Role not permitted")
                return user
        raise HTTPException(401, "Sign in", headers={"WWW-Authenticate": 'Basic realm="TRIDENT GRC"'})
    return check


def csrf_for(user):
    # csrf_for(): derive the user's CSRF token — بيطلّع توكن الـ CSRF من باسورد اليوزر
    return hmac.new(os.environ[user.upper() + "_PASSWORD"].encode(), b"csrf:" + user.encode(), "sha256").hexdigest()


def write(*allowed):
    # write(): dependency that adds a CSRF check to a login — بيضيف فحص CSRF فوق التأكد من اليوزر
    def check(user=Depends(human(*allowed)), x_csrf: str = Header("")):
        # check(): require a matching CSRF header — بيطلب هيدر CSRF مطابق قبل أي كتابة
        if not secrets.compare_digest(x_csrf.encode(), csrf_for(user).encode()):
            raise HTTPException(403, "Missing or invalid CSRF token")
        return user
    return check


def rows(db, sql, *params):
    # rows(): run a query and JSON-normalize the rows — بينفّذ الاستعلام وبيجهّز الصفوف للتحويل لنص
    cur = db.execute(sql, params)
    names = [c.name for c in cur.description]
    return [{n: (v.isoformat() if hasattr(v, "isoformat") else float(v) if type(v).__name__ == "Decimal" else v) for n, v in zip(names, r)} for r in cur.fetchall()]


# ---- pages and read APIs -----------------------------------------------------------------------------------------

@router.get("/", response_class=HTMLResponse)
def page(user=Depends(human())):
    # page(): serve the console HTML with CSP headers — بيرجّع صفحة الكونسول مع هيدرز الأمان
    return HTMLResponse((Path(__file__).parent / "ui.html").read_text(encoding="utf-8"),
                        headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
                                 "Content-Security-Policy": "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'"})


LOGOUT_HTML = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Signed out \u00b7 TRIDENT GRC</title>
<style>body{font:16px/1.5 system-ui,"Segoe UI",sans-serif;background:#0b0e14;color:#e2e8f0;display:grid;place-items:center;min-height:100vh;margin:0}
.card{background:#121822;border:1px solid #1f2733;border-radius:14px;padding:32px 36px;max-width:430px;text-align:center}
h1{font-size:20px;margin:0 0 8px}p{color:#aab2c0;margin:6px 0 20px}
a.btn{display:inline-block;background:#2d6cdf;color:#fff;text-decoration:none;padding:10px 18px;border-radius:9px;font-weight:600}</style></head>
<body><div class="card"><h1 id="h">Signing you out\u2026</h1>
<p id="p">Clearing your session from this browser.</p>
<a id="back" class="btn" href="/" style="display:none">Log in again</a></div>
<script>
(function(){
  function done(){document.getElementById('h').textContent='You are signed out';
    document.getElementById('p').textContent='Your credentials have been cleared from this browser.';
    document.getElementById('back').style.display='inline-block';}
  try{var x=new XMLHttpRequest();
    x.open('GET','/ui/api/me',true,'logout',''+Date.now());
    x.onreadystatechange=function(){if(x.readyState===4)done();};
    x.onerror=done;x.ontimeout=done;x.timeout=4000;x.send();
  }catch(e){done();}
  setTimeout(done,4500);
})();
</script></body></html>"""


@router.get("/logout", response_class=HTMLResponse)
def logout():
    # logout(): clear the cached Basic-auth credential and offer re-login — بيمسح تسجيل الدخول المخزّن في المتصفّح
    return HTMLResponse(LOGOUT_HTML, headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
                                              "Content-Security-Policy": "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'"})


@router.get("/ui/api/me")
def me(user=Depends(human())):
    # me(): return the user's identity and permissions — بيرجّع هوية اليوزر وصلاحياته والتوكن
    return dict(user=user, role=ROLES[user], csrf=csrf_for(user),
                can=dict(upload=user in ("analyst", "ciso"), generate=user in ("analyst", "ciso"), approve_policy=user == "ciso", map=user in ("analyst", "riskowner", "ciso"), adjudicate=user == "ciso", request=user in ("analyst", "riskowner", "ciso"), optimize=user in ("analyst", "riskowner", "ciso"),
                         decide=user in ("riskowner", "ciso")))


@router.get("/ui/api/overview")
def overview(user=Depends(human())):
    # overview(): summarise risks, receipts and audit health — بيلخّص المخاطر والإيصالات وحالة التدقيق للداشبورد
    recompute("system")
    with psycopg.connect() as db:
        risks = rows(db, "SELECT r.id,r.asset_id,s.residual,s.assessment FROM risks r JOIN risk_state s ON s.risk_id=r.id")
        bands = {}
        for r in risks:
            b = r["assessment"]["residual_band"]
            bands[b] = bands.get(b, 0) + 1
        counts = rows(db, "SELECT source, count(*) n FROM receipts GROUP BY source")
        pending = db.execute("SELECT (SELECT count(*) FROM treatments WHERE status IN ('pending','PENDING_CISO_APPROVAL'))+(SELECT count(*) FROM recommendations WHERE status='suggested')").fetchone()[0]
        bia = sum(1 for a in assets.values() if domain.recovery_options(a["mtd_minutes"], a["rpo_minutes"], RECOVERY)[1] is None)
        last = rows(db, "SELECT at,actor,action,subject FROM audit_events ORDER BY id DESC LIMIT 6")
        top = sorted(risks, key=lambda r: -r["residual"])[:5]
        return dict(assets=len(assets), risks=len(risks), bands=bands, receipts={c["source"]: c["n"] for c in counts}, pending=pending,
                    bia_unmet=bia, audit_ok=audit_chain_ok(db), audit_last=last,
                    top=[dict(id=t["id"], host=assets[t["asset_id"]]["hostname"], residual=t["residual"], band=t["assessment"]["residual_band"]) for t in top])


@router.get("/ui/api/assets")
def asset_list(user=Depends(human())):
    # asset_list(): list all known assets — بيرجّع كل الأصول المعروفة بالـ id المختصر
    return [dict(a, id=k, short=k[:8]) for k, a in assets.items()]


@router.get("/ui/api/bia")
def bia(user=Depends(human())):
    # bia(): recovery options per asset against MTD/RPO — بيقارن بدائل التعافي لكل أصل بحدود التوقف وفقد البيانات
    out = []
    for key, a in assets.items():
        table, pick = domain.recovery_options(a["mtd_minutes"], a["rpo_minutes"], RECOVERY)
        out.append(dict(asset=a["hostname"], id=key, tier=a["criticality_tier"], mtd=a["mtd_minutes"], rpo=a["rpo_minutes"],
                        wrt=domain.DEFAULT_WRT_MIN, options=table, cheapest=pick))
    return dict(equation="RTO + WRT <= MTD, and RPO <= approved data-loss tolerance (checked separately)",
                assumption=f"WRT {domain.DEFAULT_WRT_MIN} min and strategy values are synthetic assumptions until the BIA owner supplies data",
                rows=out)


@router.get("/ui/api/risks")
def risk_list(user=Depends(human())):
    # risk_list(): list risks with scores and provenance — بيرجّع المخاطر بدرجاتها ومصدرها
    recompute("system")
    with psycopg.connect() as db:
        data = rows(db, """SELECT r.id,r.asset_id,r.scenario,r.source,s.likelihood,s.effectiveness,s.inherent,s.residual,s.assessment,s.causes,s.updated_at,
                           (SELECT count(*) FROM treatments t WHERE t.risk_id=r.id AND t.status IN ('pending','PENDING_CISO_APPROVAL')) pending
                           FROM risks r JOIN risk_state s ON s.risk_id=r.id ORDER BY s.residual DESC, r.id""")
    for d in data:
        d["host"] = assets[d["asset_id"]]["hostname"]
        d["provenance"] = "Reported by peer service (Red/Blue)" if d["causes"] else "Synthetic seed"
    return data


@router.get("/ui/api/risks/{rid}/history")
def risk_history(rid: str, user=Depends(human())):
    # risk_history(): return the residual change log for a risk — بيرجّع تاريخ تغيّر الخطر المتبقّي
    with psycopg.connect() as db:
        return rows(db, "SELECT at,residual_before,residual_after,likelihood,causes FROM risk_history WHERE risk_id=%s ORDER BY id DESC LIMIT 50", rid)


@router.get("/ui/api/integration")
def integration(user=Depends(human())):
    # integration(): list recent Red/Blue receipts — بيرجّع آخر إيصالات ريد وبلو واصولها
    with psycopg.connect() as db:
        data = rows(db, "SELECT source,event_id,revision,received_at,payload->>'target_asset' asset,payload->>'mitre_technique_id' technique FROM receipts ORDER BY received_at DESC LIMIT 100")
    for d in data:
        d["host"] = assets.get(d["asset"], {}).get("hostname", "unknown")
    return dict(receipts=data, contract="Duplicates return 200 and are not double-counted. Unknown assets, malformed bodies and stale revisions are rejected with 4xx and never stored.")


@router.get("/ui/api/incidents")
def incident_list(user=Depends(human())):
    # incident_list(): build AAR drafts from latest Blue data — بيجهّز مسودات المراجعة من آخر بيانات بلو
    with psycopg.connect() as db:
        latest, finds = {}, {}
        for source, event, revision, payload in db.execute("SELECT source,event_id,revision,payload FROM receipts ORDER BY revision"):
            (latest if source == "BLUE" else finds)[event] = payload
    return [dict(aar=domain.aar_draft(i, finds.get(i.get("finding_id"))), host=assets.get(i["target_asset"], {}).get("hostname")) for i in latest.values()]


@router.get("/ui/api/audit")
def audit_list(user=Depends(human())):
    # audit_list(): return audit events and chain status — بيرجّع أحداث التدقيق وحالة السلسلة
    with psycopg.connect() as db:
        return dict(chain_ok=audit_chain_ok(db), events=rows(db, "SELECT id,at,actor,role,action,subject,detail,left(hash,12) hash FROM audit_events ORDER BY id DESC LIMIT 200"))


@router.get("/ui/api/status")
def status(user=Depends(human())):
    # status(): report blocked ADRs and delivered outcomes — بيرجّع الحاجات المعلّقة والنواتج اللي اتسلّمت
    return dict(pending=[
        dict(id="ADR-004", title="Egypt PDPL source text", blocked_by="Official Gazette edition not confirmed", note="PDPL clauses and deadlines are marked as not verified."),
        dict(id="ADR-005", title="ISO/IEC 27001 and 42001 licensed texts", blocked_by="Licensed edition access", note="Seed clauses are project paraphrases with citations, not the standard text."),
        dict(id="GRC-0201", title="SSO or external identity", blocked_by="ADR-008", note="Local development logins are used."),
        dict(id="M08-02", title="Scanned PDF pages", blocked_by="No OCR", note="Upload the text version. The parser says so instead of guessing."),
    ], outcomes=[
        dict(id="PRD-01", title="Upload and extract requirements", state="Live", evidence="PDF, DOCX and text upload with page-cited clauses, an immediate hybrid index (words and meaning) and an LLM that states each obligation with a checked quote. Scanned pages need OCR"),
        dict(id="PRD-02", title="Cross-framework mapping", state="Live", evidence="28 curated mappings with rationale, rule and LLM proposals for uploads, human confirm or reject. Not validated by a legal reviewer"),
        dict(id="PRD-03", title="Gaps and conflicts", state="Live", evidence="Numeric gap analysis, drift from verified Red findings, retention conflicts with CISO adjudication"),
        dict(id="PRD-04", title="Configurable risk register", state="Implemented", evidence="Six selectable methodology profiles with visible parameters, dependency and STRIDE review, recalculation from receipts"),
        dict(id="PRD-05", title="Budget optimizer", state="Implemented", evidence="Exhaustive solver with known-optimum, dependency and exclusion tests. Accept and policy exception wait for the CISO"),
        dict(id="PRD-06", title="BIA, recovery and SLA", state="Implemented", evidence="Hard RTO + WRT <= MTD gate, independent RPO, site choice by MTD and budget, supplier SLA audit"),
        dict(id="PRD-07", title="Red/Blue exchange", state="Implemented", evidence="JSON and SARIF 2.1.0 intake, idempotency and rejection tests, native delivery from blue-soc"),
        dict(id="PRD-08", title="Audit-ready evidence", state="Implemented", evidence="Hash-chained audit, one trace per asset, breach clock, scored after-action review with sign-off"),
    ])


# ---- writes -----------------------------------------------------------------------------------------------------------

@router.post("/ui/api/treatments")
def request_treatment(body: dict, user=Depends(write("analyst", "riskowner", "ciso"))):
    # request_treatment(): record a treatment request with checks — بيسجّل طلب معالجة بعد التأكد من الاستراتيجية والمبرّر
    strategy, rid, why = body.get("strategy"), body.get("risk_id"), (body.get("rationale") or "").strip()
    if strategy not in STRATEGIES or not why or len(why) > 1000:
        raise HTTPException(422, "Strategy and rationale are required")
    control, expires = None, None
    if strategy == "policy_exception":
        try:
            expires = date.fromisoformat(str(body.get("expires_on")))
        except ValueError:
            raise HTTPException(422, "A policy exception needs an end date")
        if not date.today() < expires <= date.today() + timedelta(days=365):
            raise HTTPException(422, "A policy exception must end within one year")
        control = body.get("control_id")
    state = WAITING if strategy in CISO_ONLY else "pending"
    with psycopg.connect() as db:
        if strategy == "policy_exception" and not db.execute("SELECT 1 FROM org_controls WHERE id=%s", (control,)).fetchone():
            raise HTTPException(422, "A policy exception needs the control it departs from")
        if not db.execute("SELECT 1 FROM risks WHERE id=%s", (rid,)).fetchone():
            raise HTTPException(404, "Unknown risk")
        tid = str(uuid.uuid4())
        db.execute("INSERT INTO treatments(id,risk_id,strategy,rationale,requested_by,status,control_id,expires_on) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)", (tid, rid, strategy, why, user, state, control, expires))
        audit(db, user, ROLES[user], "treatment.requested", rid, dict(strategy=strategy, id=tid, control=control, expires_on=str(expires) if expires else None))
    return dict(id=tid, status=state)


@router.get("/ui/api/treatments")
def treatment_list(user=Depends(human())):
    # treatment_list(): list the latest treatment requests — بيرجّع آخر طلبات المعالجة
    with psycopg.connect() as db:
        return rows(db, "SELECT id,risk_id,strategy,rationale,requested_by,status,decided_by,decided_at,note,created_at,control_id,expires_on FROM treatments ORDER BY created_at DESC LIMIT 100")


def decide_rules(strategy, requester, user):
    # decide_rules(): enforce who may decide a treatment — بيطبّق إن حد ميقدرش يقرّر على طلبه والقبول للسيزو
    if user == requester:
        raise HTTPException(403, "You cannot decide your own request")
    if strategy in CISO_ONLY and user != "ciso":
        raise HTTPException(403, "Risk acceptance and policy exceptions require CISO approval")


@router.post("/ui/api/treatments/{tid}/decision")
def decide_treatment(tid: str, body: dict, user=Depends(write("riskowner", "ciso"))):
    # decide_treatment(): approve or reject a treatment — بيقبل أو يرفض طلب المعالجة ويسجّله في التدقيق
    verdict, note = body.get("decision"), (body.get("note") or "").strip()[:500]
    if verdict not in ("approve", "reject"):
        raise HTTPException(422, "Decision must be approve or reject")
    with psycopg.connect() as db:
        t = db.execute("SELECT strategy,requested_by,status,risk_id FROM treatments WHERE id=%s FOR UPDATE", (tid,)).fetchone()
        if not t:
            raise HTTPException(404, "Unknown request")
        if t[2] not in ("pending", WAITING):
            raise HTTPException(409, "Already decided")
        decide_rules(t[0], t[1], user)
        if t[0] in CISO_ONLY and not note:
            raise HTTPException(422, "The CISO must record a written rationale")
        state = "approved" if verdict == "approve" else "rejected"
        db.execute("UPDATE treatments SET status=%s,decided_by=%s,decided_at=now(),note=%s WHERE id=%s", (state, user, note, tid))
        audit(db, user, ROLES[user], "treatment." + state, t[3], dict(strategy=t[0], requested_by=t[1], id=tid, note=note))
    return dict(status=state)


@router.get("/ui/api/optimizer")
def optimizer_state(user=Depends(human())):
    # optimizer_state(): return the safeguard catalog and past runs — بيرجّع كتالوج الضوابط وتشغيلات المحسّن السابقة
    with psycopg.connect() as db:
        return dict(catalog=SAFEGUARDS, currency="synthetic units (ADR-010)", recommendations=rows(db, "SELECT id,created_by,budget,result,status,decided_by,decided_at,created_at FROM recommendations ORDER BY created_at DESC LIMIT 20"))


@router.post("/ui/api/optimizer/run")
def optimizer_run(body: dict, user=Depends(write("analyst", "riskowner", "ciso"))):
    # optimizer_run(): run the budget optimizer and store it — بيشغّل محسّن الميزانية ويخزّن النتيجة كاقتراح
    budget = body.get("budget")
    if isinstance(budget, bool) or not isinstance(budget, (int, float)) or not 0 <= budget <= 10_000_000:
        raise HTTPException(422, "Budget must be a number between 0 and 10,000,000")
    recompute("system")
    with psycopg.connect() as db:
        risks = [dict(id=r, role=assets[a]["role"], tier=assets[a]["criticality_tier"], likelihood=l, effectiveness=e)
                 for r, a, l, e in db.execute("SELECT r.id,r.asset_id,s.likelihood,s.effectiveness FROM risks r JOIN risk_state s ON s.risk_id=r.id")]
        result = domain.optimize(risks, SAFEGUARDS, budget)
        result["names"] = {s["id"]: s["name"] for s in SAFEGUARDS if s["id"] in result["chosen"]}
        rid = str(uuid.uuid4())
        db.execute("INSERT INTO recommendations(id,created_by,budget,result) VALUES (%s,%s,%s,%s)", (rid, user, budget, Jsonb(result)))
        audit(db, user, ROLES[user], "optimizer.suggested", rid, dict(budget=budget, chosen=result["chosen"], reduction=result["reduction"]))
    return dict(id=rid, **result)


@router.post("/ui/api/recommendations/{rid}/decision")
def decide_recommendation(rid: str, body: dict, user=Depends(write("riskowner", "ciso"))):
    # decide_recommendation(): approve or reject a recommendation — بيقبل أو يرفض اقتراح المحسّن من غير ما يطبّقه
    verdict = body.get("decision")
    if verdict not in ("approve", "reject"):
        raise HTTPException(422, "Decision must be approve or reject")
    with psycopg.connect() as db:
        r = db.execute("SELECT created_by,status FROM recommendations WHERE id=%s FOR UPDATE", (rid,)).fetchone()
        if not r:
            raise HTTPException(404, "Unknown recommendation")
        if r[1] != "suggested":
            raise HTTPException(409, "Already decided")
        if user == r[0]:
            raise HTTPException(403, "You cannot decide your own recommendation")
        state = "approved" if verdict == "approve" else "rejected"
        db.execute("UPDATE recommendations SET status=%s,decided_by=%s,decided_at=now() WHERE id=%s", (state, user, rid))
        audit(db, user, ROLES[user], "optimizer." + state, rid, dict(created_by=r[0]))
    return dict(status=state, note="Approval records the decision only. Nothing is applied automatically.")
