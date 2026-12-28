"""Risk methodology choice, threat model, SLA audit, breach clock, after-action review and trace routes.

SRS M10-01/02, M12-01/02/03/04 and E07-01. All rules live in resilience.py and domain.py. AI suggestions are made in
assist.py and only shown here. Nothing on this page sends a message to anyone outside.
"""

import uuid
from datetime import datetime, timezone

import psycopg
from fastapi import APIRouter, Depends, HTTPException
from psycopg.types.json import Jsonb

import domain
import knowledge as kb
import resilience as rs
from console import RECOVERY, ROLES, assets, audit, human, recompute, rows, write

router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS methodology_choices (id bigserial PRIMARY KEY, method text NOT NULL, params jsonb NOT NULL, reason text NOT NULL,
  chosen_by text NOT NULL, at timestamptz DEFAULT now());
CREATE TABLE IF NOT EXISTS threat_reviews (threat_id text PRIMARY KEY, decision text NOT NULL, note text NOT NULL, by_user text NOT NULL, at timestamptz DEFAULT now());
CREATE TABLE IF NOT EXISTS sla_audits (id uuid PRIMARY KEY, name text, asset_id text, result jsonb, uploaded_by text, created_at timestamptz DEFAULT now());
CREATE TABLE IF NOT EXISTS breach_cases (id uuid PRIMARY KEY, incident_id text UNIQUE NOT NULL, aware_at timestamptz NOT NULL, regimes jsonb NOT NULL,
  data_note text NOT NULL, sent jsonb NOT NULL DEFAULT '{}', opened_by text NOT NULL, approved_by text, approved_at timestamptz, created_at timestamptz DEFAULT now());
CREATE TABLE IF NOT EXISTS aar_signoffs (incident_id text, revision bigint, root_cause text NOT NULL, lessons text NOT NULL, signed_by text NOT NULL,
  at timestamptz DEFAULT now(), PRIMARY KEY (incident_id, revision));
"""


def init():
    # init(): create the resilience module tables — بيعمل جداول موديول الـ resilience في قاعدة البيانات
    with psycopg.connect() as db:
        db.execute("SELECT pg_advisory_xact_lock(4193)")
        db.execute(SCHEMA)


def text(body, field, limit=1000):
    # text(): require a non-empty bounded string field — بيتأكد إن الحقل نص موجود وطوله في الحدود
    value = body.get(field)
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise HTTPException(422, f"{field.replace('_', ' ')} is required, up to {limit} characters")
    return value.strip()


def utcnow():
    # utcnow(): current time in UTC — بيرجّع الوقت الحالي بالتوقيت العالمي
    return datetime.now(timezone.utc)


def receipts(db):
    """Latest Blue revision per incident, every Blue revision, and Red findings."""
    # receipts(): split stored receipts into findings and revisions — بيقسّم الإيصالات لفايندنجز وريفيجنز وآخر نسخة لكل حادثة
    findings, revisions = {}, []
    for r in rows(db, "SELECT source,event_id,revision,payload,received_at FROM receipts ORDER BY received_at, revision"):
        if r["source"] == "RED":
            findings[r["event_id"]] = r
        elif r["source"] == "BLUE":
            revisions.append(r)
    latest = {}
    for r in revisions:
        if r["event_id"] not in latest or r["revision"] > latest[r["event_id"]]["revision"]:
            latest[r["event_id"]] = r
    return findings, revisions, latest


# ---- methodology (M10-01) ---------------------------------------------------------------------------------------------

def active_method(db):
    # active_method(): read the currently chosen methodology — بيرجّع الميثودولوجي المختارة دلوقتي أو الافتراضية
    row = rows(db, "SELECT method,params,reason,chosen_by,at FROM methodology_choices ORDER BY id DESC LIMIT 1")
    return row[0] if row else dict(method="NIST-800-30", params={}, reason="Project default", chosen_by="system", at=None)


@router.get("/ui/api/methodology")
def methodology(method: str = "", user=Depends(human())):
    # methodology(): score every risk under a chosen method — بيحسب كل المخاطر بالميثودولوجي المطلوبة للعرض
    recompute("system")
    with psycopg.connect() as db:
        active = active_method(db)
        state = rows(db, "SELECT r.id,r.asset_id,s.likelihood,s.effectiveness FROM risks r JOIN risk_state s ON s.risk_id=r.id ORDER BY r.id")
        past = rows(db, "SELECT method,params,reason,chosen_by,at FROM methodology_choices ORDER BY id DESC LIMIT 20")
    shown = method or active["method"]
    if shown not in rs.METHODS:
        raise HTTPException(422, "Unknown methodology")
    params = active["params"] if shown == active["method"] else {}
    scored = []
    for s in state:
        a = assets[s["asset_id"]]
        # real columns come back as floats like 0.6499999, the stored inputs have two decimals
        r = rs.score(shown, a["criticality_tier"], s["likelihood"], round(s["effectiveness"], 2), params)
        scored.append(dict(id=s["id"], host=a["hostname"], **{k: r[k] for k in ("inputs", "inherent", "inherent_band", "inherent_working", "residual", "residual_band", "residual_working")}))
    return dict(active=active, shown=shown, params=rs.check_params(shown, params), history=past,
                methods=[dict(id=k, name=m["name"], formula=m["formula"], max=m["max"], params=m["params"]) for k, m in rs.METHODS.items()],
                rows=sorted(scored, key=lambda r: (-rs.BAND.index(r["residual_band"]), -r["residual"], r["id"])),
                note="Simplified project profiles that follow the structure of each method. Not a claim of conformance. The register, history and optimizer always "
                     "use the NIST style score, so past decisions stay comparable. Scores from two methods share bands, not numbers.")


@router.post("/ui/api/methodology")
def choose_method(body: dict, user=Depends(write("analyst", "riskowner", "ciso"))):
    # choose_method(): validate and record a methodology choice — بيتأكد من الاختيار ويسجّله مع السبب في التدقيق
    method, reason = body.get("method"), text(body, "reason")
    params = body.get("params") or {}
    if not isinstance(params, dict):
        raise HTTPException(422, "params must be an object")
    try:
        rs.check_params(method, params)
    except (ValueError, TypeError) as e:
        raise HTTPException(422, str(e))
    with psycopg.connect() as db:
        before = active_method(db)["method"]
        db.execute("INSERT INTO methodology_choices(method,params,reason,chosen_by) VALUES (%s,%s,%s,%s)", (method, Jsonb(params), reason, user))
        audit(db, user, ROLES[user], "methodology.selected", method, dict(before=before, params=params, reason=reason))
    return dict(status="selected", method=method)


# ---- threat model (M10-02) ----------------------------------------------------------------------------------------------

@router.get("/ui/api/threat-model")
def threat_model(user=Depends(human())):
    # threat_model(): build the dependency graph and STRIDE threats — بيبني الجراف وتهديدات STRIDE ونقط الانهيار المفردة
    with psycopg.connect() as db:
        findings, _, _ = receipts(db)
        reviews = {r["threat_id"]: r for r in rows(db, "SELECT * FROM threat_reviews")}
        ideas = rows(db, "SELECT * FROM ai_suggestions WHERE kind IN ('threat','single point') AND status<>'superseded' ORDER BY created_at DESC, kind DESC, id")
    edges = rs.graph(assets)
    items = rs.threats(assets, [f["payload"] for f in findings.values()])
    for t in items:
        t["review"] = reviews.get(t["id"])
    name = lambda k: assets[k]["hostname"]
    return dict(edges=[dict(e, source=name(e["source"]), target=name(e["target"])) for e in edges], cycles=[name(c) for c in rs.cycles(edges)],
                spof=rs.single_points(assets, edges), ideas=ideas, threats=sorted(items, key=lambda t: (not t["evidence"], t["host"], t["category"])),
                note="Rules propose, an analyst decides. A threat without a verified Red finding is a hypothesis. The network path edges are an assumption: "
                     "every lab host needs the gateway to be reachable.")


@router.post("/ui/api/threat-model/review")
def threat_review(body: dict, user=Depends(write("analyst", "riskowner", "ciso"))):
    # threat_review(): record an analyst decision on a threat — بيسجّل قرار المحلّل على تهديد ويمنع رفض المدعوم بدليل
    tid, decision, note = body.get("threat_id"), body.get("decision"), text(body, "note")
    if decision not in ("relevant", "not relevant"):
        raise HTTPException(422, "decision must be relevant or not relevant")
    with psycopg.connect() as db:
        findings, _, _ = receipts(db)
        match = [t for t in rs.threats(assets, [f["payload"] for f in findings.values()]) if t["id"] == tid]
        if not match:
            raise HTTPException(404, "Unknown threat")
        if match[0]["evidence"] and decision == "not relevant":
            raise HTTPException(409, "A verified Red finding supports this threat. It cannot be dismissed")
        db.execute("""INSERT INTO threat_reviews(threat_id,decision,note,by_user) VALUES (%s,%s,%s,%s)
                      ON CONFLICT (threat_id) DO UPDATE SET decision=EXCLUDED.decision, note=EXCLUDED.note, by_user=EXCLUDED.by_user, at=now()""", (tid, decision, note, user))
        audit(db, user, ROLES[user], "threat.reviewed", tid, dict(decision=decision, note=note))
    return dict(status=decision)


# ---- BIA input check, recovery site and SLA (M12-01, M12-02) --------------------------------------------------------------

@router.post("/ui/api/bia/validate")
def bia_validate(body: dict, user=Depends(write("analyst", "riskowner", "ciso"))):
    """Hard gate: a plan that breaks the invariant is refused, not stored with a warning."""
    # bia_validate(): hard gate on the BIA timeline and RPO — بيرفض الخطة لو عدّت حد التوقف أو فقد البيانات
    try:
        unit = body.get("unit", "minutes")
        values = [domain.to_minutes(body.get(k), unit) for k in ("mtd", "rto", "wrt", "rpo", "rpo_limit")]
        result = domain.validate_bia(*values)
    except (ValueError, TypeError) as e:
        raise HTTPException(422, str(e))
    if not (result["timeline_ok"] and result["rpo_ok"]):
        failed = [t for ok, t in ((result["timeline_ok"], "RTO + WRT must not exceed MTD: " + result["timeline"]), (result["rpo_ok"], result["rpo"])) if not ok]
        raise HTTPException(422, "Rejected. " + ". ".join(failed) + " (minutes)")
    return dict(result, accepted=True)


@router.get("/ui/api/recovery-site")
def recovery_site(budget: float, user=Depends(human())):
    # recovery_site(): recommend a recovery site per asset — بيقترح موقع تعافي لكل أصل في حدود الميزانية
    if not 0 <= budget <= 10_000_000:
        raise HTTPException(422, "Budget must be between 0 and 10,000,000")
    return dict(budget=budget, rows=[dict(asset=a["hostname"], tier=a["criticality_tier"], mtd=a["mtd_minutes"], rpo=a["rpo_minutes"], **rs.recommend_site(a, RECOVERY, budget)) for a in assets.values()],
                note="Budget is per asset and year in synthetic units. Strategy values are synthetic assumptions.")


@router.get("/ui/api/sla")
def sla_list(user=Depends(human())):
    # sla_list(): list past SLA audits and assets — بيرجّع تدقيقات الـ SLA السابقة وقايمة الأصول
    with psycopg.connect() as db:
        data = rows(db, "SELECT * FROM sla_audits ORDER BY created_at DESC LIMIT 20")
    for d in data:
        d["host"] = assets.get(d["asset_id"], {}).get("hostname")
    return dict(audits=data, assets=[dict(id=k, host=a["hostname"]) for k, a in assets.items()])


@router.post("/ui/api/sla")
def sla_audit(body: dict, user=Depends(write("analyst", "riskowner", "ciso"))):
    # sla_audit(): audit an uploaded SLA document — بيحلّل مستند الـ SLA المرفوع ويخزّن العلامات
    name, asset_id = text(body, "name", 200), body.get("asset_id") or None
    if asset_id and asset_id not in assets:
        raise HTTPException(422, "Unknown asset")
    try:
        result = rs.audit_sla(kb.read_document(name, body.get("content_b64")), assets.get(asset_id))
    except Exception as e:
        raise HTTPException(422, "Cannot read document: " + str(e)[:200])
    aid = str(uuid.uuid4())
    with psycopg.connect() as db:
        db.execute("INSERT INTO sla_audits(id,name,asset_id,result,uploaded_by) VALUES (%s,%s,%s,%s,%s)", (aid, name, asset_id, Jsonb(result), user))
        audit(db, user, ROLES[user], "sla.audited", name, dict(id=aid, counts=result["counts"]))
    return dict(id=aid, **result)


# ---- breach clock (M12-03) -------------------------------------------------------------------------------------------------

def moment(value, name, low=None):
    # moment(): parse a past ISO time with bounds — بيقرا وقت ISO ويتأكد إنه مش في المستقبل ولا قبل اللي قبله
    try:
        at = rs.parse_utc(value)
    except (ValueError, TypeError, OverflowError):
        raise HTTPException(422, f"{name} must be an ISO date and time with a time zone")
    if at > utcnow():
        raise HTTPException(422, f"{name} cannot be in the future")
    if low and at < low:
        raise HTTPException(422, f"{name} is before the earlier step it depends on")
    return at


@router.get("/ui/api/breaches")
def breach_list(user=Depends(human())):
    # breach_list(): open breach cases with live clocks and drafts — بيرجّع حالات الخرق المفتوحة بساعاتها ومسوداتها
    now = utcnow()
    with psycopg.connect() as db:
        _, _, latest = receipts(db)
        cases = rows(db, "SELECT * FROM breach_cases ORDER BY created_at DESC")
    for c in cases:
        incident = latest[c["incident_id"]]["payload"]
        asset = assets[incident["target_asset"]]
        c["clock"] = rs.breach_clock(c["aware_at"], c["regimes"], c["sent"], now.isoformat())
        c["host"], c["draft"] = asset["hostname"], rs.breach_draft(c, incident, asset, c["clock"])
        c["level"] = rs.escalation(asset["criticality_tier"], c["clock"])
        c["called"] = [r["role"] for r in rs.CSIRT if r["level"] <= c["level"]]
    open_ids = {c["incident_id"] for c in cases}
    return dict(now=now.isoformat(), cases=cases, csirt=rs.CSIRT,
                incidents=[dict(id=k, host=assets[v["payload"]["target_asset"]]["hostname"], technique=v["payload"]["mitre_technique_id"], detected_at=v["payload"]["detected_at"])
                           for k, v in latest.items() if k not in open_ids],
                note="The clock starts when a person records that the organisation became aware of a personal data breach. The platform sends nothing. A person sends the notice and records the time.")


@router.post("/ui/api/breaches")
def breach_open(body: dict, user=Depends(write("analyst", "riskowner", "ciso"))):
    # breach_open(): open a breach case for an incident — بيفتح حالة خرق لحادثة ويبدأ الساعة
    incident_id, regimes, note = body.get("incident_id"), body.get("regimes"), text(body, "data_note")
    if not isinstance(regimes, list) or not regimes or any(r not in ("GDPR", "PDPL") for r in regimes):
        raise HTTPException(422, "Choose GDPR, PDPL or both")
    with psycopg.connect() as db:
        _, _, latest = receipts(db)
        if incident_id not in latest:
            raise HTTPException(404, "Unknown incident")
        started = latest[incident_id]["payload"].get("started_at")
        aware = moment(body.get("aware_at"), "Awareness time", rs.parse_utc(started) if started else None)
        cid = str(uuid.uuid4())
        made = db.execute("INSERT INTO breach_cases(id,incident_id,aware_at,regimes,data_note,opened_by) VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING id",
                          (cid, incident_id, aware, Jsonb(sorted(set(regimes))), note, user)).fetchone()
        if not made:
            raise HTTPException(409, "A breach case already exists for this incident")
        audit(db, user, ROLES[user], "breach.opened", incident_id, dict(id=cid, aware_at=aware.isoformat(), regimes=regimes))
    return dict(id=cid)


def case_for_update(db, cid):
    # case_for_update(): lock and fetch a breach case by id — بيقفل ويجيب حالة الخرق بالـ id للتعديل
    try:
        uuid.UUID(cid)
    except ValueError:
        raise HTTPException(404, "Unknown case")
    found = rows(db, "SELECT * FROM breach_cases WHERE id=%s FOR UPDATE", cid)
    if not found:
        raise HTTPException(404, "Unknown case")
    return found[0]


@router.post("/ui/api/breaches/{cid}/approve")
def breach_approve(cid: str, body: dict, user=Depends(write("ciso"))):
    # breach_approve(): CISO approves sending a notice — السيزو بيوافق على إرسال الإخطار من غير ما يبعته
    note = text(body, "note")
    with psycopg.connect() as db:
        case = case_for_update(db, cid)
        if case["approved_by"]:
            raise HTTPException(409, "Already approved")
        if case["opened_by"] == user:
            raise HTTPException(403, "You cannot approve a case you opened")
        db.execute("UPDATE breach_cases SET approved_by=%s, approved_at=now() WHERE id=%s", (user, cid))
        audit(db, user, ROLES[user], "breach.notice_approved", case["incident_id"], dict(id=cid, note=note))
    return dict(status="approved", note="Approval lets a person send the notice. Nothing was sent.")


@router.post("/ui/api/breaches/{cid}/sent")
def breach_sent(cid: str, body: dict, user=Depends(write("analyst", "riskowner", "ciso"))):
    # breach_sent(): record that a notice was sent — بيسجّل إن الإخطار اتبعت لواجب معيّن بعد الموافقة
    duty = next((d for d in rs.DUTIES if d["id"] == body.get("duty")), None)
    with psycopg.connect() as db:
        case = case_for_update(db, cid)
        if not duty or duty["regime"] not in case["regimes"]:
            raise HTTPException(422, "This duty does not apply to the case")
        if not case["approved_by"]:
            raise HTTPException(409, "The CISO has not approved the notice")
        if duty["id"] in case["sent"]:
            raise HTTPException(409, "Already recorded")
        if duty.get("after") and duty["after"] not in case["sent"]:
            raise HTTPException(409, "Record the notice to the authority first")
        at = moment(body.get("sent_at") or utcnow().isoformat(), "Sent time", rs.parse_utc(case["sent"].get(duty.get("after")) or case["aware_at"]))
        db.execute("UPDATE breach_cases SET sent = sent || %s WHERE id=%s", (Jsonb({duty["id"]: at.isoformat()}), cid))
        audit(db, user, ROLES[user], "breach.notice_recorded", case["incident_id"], dict(id=cid, duty=duty["id"], sent_at=at.isoformat()))
    return dict(status="recorded")


# ---- after-action review (M12-04) ---------------------------------------------------------------------------------------------

@router.get("/ui/api/aar")
def aar_list(user=Depends(human())):
    # aar_list(): scored after-action reviews with sign-off — بيرجّع مراجعات ما بعد الحادث مقيّمة مع حالة التوقيع
    with psycopg.connect() as db:
        findings, _, latest = receipts(db)
        signed = {(r["incident_id"], r["revision"]): r for r in rows(db, "SELECT * FROM aar_signoffs")}
        names = {r["id"]: r["name"] for r in rows(db, "SELECT id,name FROM org_controls")}
        drafts = {r["subject"]: r for r in rows(db, "SELECT * FROM ai_suggestions WHERE kind='aar' AND status<>'superseded' ORDER BY created_at")}
    out = []
    for key, r in latest.items():
        incident, asset = r["payload"], assets[r["payload"]["target_asset"]]
        finding = findings.get(incident.get("finding_id"), {}).get("payload")
        review = rs.score_aar(incident, asset["criticality_tier"], finding)
        for a in review["recommendations"]:
            a["control_name"] = names.get(a["control"])
        out.append(dict(host=asset["hostname"], tier=asset["criticality_tier"], aar=domain.aar_draft(incident, finding), received_at=r["received_at"],
                        signoff=signed.get((key, r["revision"])), draft=drafts.get(f"{key}:{r['revision']}"), **review))
    return sorted(out, key=lambda x: x["received_at"], reverse=True)


@router.post("/ui/api/aar/{incident_id}/signoff")
def aar_signoff(incident_id: str, body: dict, user=Depends(write("riskowner", "ciso"))):
    # aar_signoff(): sign off a specific AAR revision — بيوقّع على نسخة محدّدة من المراجعة ويمنع التكرار
    cause, lessons, revision = text(body, "root_cause", 2000), text(body, "lessons", 2000), body.get("revision")
    with psycopg.connect() as db:
        _, _, latest = receipts(db)
        if incident_id not in latest:
            raise HTTPException(404, "Unknown incident")
        if revision != latest[incident_id]["revision"]:
            raise HTTPException(409, "A newer revision exists. Reload the review")
        if not db.execute("INSERT INTO aar_signoffs(incident_id,revision,root_cause,lessons,signed_by) VALUES (%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING revision",
                          (incident_id, revision, cause, lessons, user)).fetchone():
            raise HTTPException(409, "Already signed")
        audit(db, user, ROLES[user], "aar.signed", incident_id, dict(revision=revision, root_cause=cause, lessons=lessons))
    return dict(status="signed")


# ---- one trace view (E07-01) ----------------------------------------------------------------------------------------------------

@router.get("/ui/api/timeline")
def trace_timeline(asset_id: str = "", user=Depends(human())):
    # trace_timeline(): one ordered trace for an asset — بيجمّع خط زمني واحد مرتّب لكل أحداث الأصل
    if asset_id and asset_id not in assets:
        raise HTTPException(404, "Unknown asset")
    with psycopg.connect() as db:
        findings, revisions, latest = receipts(db)
        busy = [r["payload"]["target_asset"] for r in revisions] or [f["payload"]["target_asset"] for f in findings.values()]
        chosen = asset_id or (busy[-1] if busy else next(iter(assets)))
        risk = "R-" + chosen[:8]
        history = rows(db, "SELECT * FROM risk_history WHERE risk_id=%s ORDER BY id DESC LIMIT 200", risk)
        treatments = rows(db, "SELECT * FROM treatments WHERE risk_id=%s ORDER BY created_at DESC LIMIT 100", risk)
        signed = rows(db, "SELECT * FROM aar_signoffs")
    mine = [r for r in latest.values() if r["payload"]["target_asset"] == chosen]
    steps = rs.timeline(chosen, [f for f in findings.values() if f["payload"]["target_asset"] == chosen], mine, history, treatments)
    steps += [dict(at=rs.parse_utc(s["at"]).isoformat(), step="AAR signed", text=s["root_cause"][:160], origin="signed by " + s["signed_by"], ref=s["incident_id"])
              for s in signed if s["incident_id"] in {r["event_id"] for r in mine}]
    a = assets[chosen]
    return dict(asset=dict(id=chosen, host=a["hostname"], tier=a["criticality_tier"], mtd=a["mtd_minutes"], rpo=a["rpo_minutes"], standards=a["applicable_standards"]),
                assets=[dict(id=k, host=v["hostname"], busy=k in busy) for k, v in assets.items()],
                steps=sorted(steps, key=lambda s: s["at"], reverse=True)[:200],
                chain="Asset, Red finding, verified chain, Blue alert, containment, risk update, after-action review")
