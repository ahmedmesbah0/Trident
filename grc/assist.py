# مساعدة الـ LLM للـ GRC: كل مسار بيجمّع المصادر، يسأل الوسيط، يتأكد من الرد، ويخزّنه متعلّم عليه "AI"، من غير ما يغيّر أي درجة أو موافقة.
"""LLM assistance for GRC (SRS M08-02, M08-03, M09-02, M10-02, M12-04).

Every route here follows the same steps: collect sources, ask the broker, check the answer in advisor.py, store it marked as
AI. No route changes a risk score, a coverage number or an approval. When the broker is down the rules still work."""

import uuid

import psycopg
from fastapi import APIRouter, Depends, HTTPException
from psycopg.types.json import Jsonb

import advisor
import knowledge as kb
import rag
import resilience as rs
from compliance import all_clauses, controls
from console import ROLES, assets, audit, rows, write

router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS ai_suggestions (id uuid PRIMARY KEY, kind text NOT NULL, subject text NOT NULL, body jsonb NOT NULL, how jsonb NOT NULL,
  status text NOT NULL DEFAULT 'suggested', requested_by text NOT NULL, decided_by text, decided_at timestamptz, note text, created_at timestamptz DEFAULT now());
"""
AT_ONCE, MOST, OPTIONS = 5, 30, 4  # clauses in one prompt, clauses in one request, candidates for each clause


def init():
    # init(): create table — بينشئ جدول اقتراحات الذكاء الاصطناعي
    with psycopg.connect() as db:
        db.execute("SELECT pg_advisory_xact_lock(4194)")
        db.execute(SCHEMA)


def ask_model(user, task, data, subject=""):
    """The broker call. A failure is audited too, so the trail shows every time a model was asked."""
    # ask_model(): call broker — بيطلب رد من الوسيط وبيسجّل المحاولة حتى لو فشلت
    try:
        answer, how = advisor.call(task, data, subject)
    except advisor.Unavailable as e:
        with psycopg.connect() as db:
            audit(db, user, ROLES[user], "ai.unavailable", task, dict(reason=str(e)[:200]))
        raise HTTPException(e.status, f"{e}. The rules and the search still work.")
    return answer, how


def record(db, user, task, subject, how, kept, dropped):
    # record(): audit AI call — بيسجّل تفاصيل استدعاء النموذج للمراجعة
    audit(db, user, ROLES[user], "ai." + task, subject, dict(model=how.get("model"), prompt=how.get("prompt"), tokens=how.get("tokens"), kept=kept, dropped=dropped))


def store(db, user, kind, subject, body, how):
    # store(): save suggestion — بيخزّن اقتراح الـ AI ويعلّم القديم إنه اتجاوز
    db.execute("UPDATE ai_suggestions SET status='superseded' WHERE kind=%s AND subject=%s AND status='suggested'", (kind, subject))
    db.execute("INSERT INTO ai_suggestions(id,kind,subject,body,how,requested_by) VALUES (%s,%s,%s,%s,%s,%s)", (uuid.uuid4(), kind, subject, Jsonb(body), Jsonb(how), user))


# ---- uploaded regulation (M08-02, M09-01, M09-02) ----------------------------------------------------------------------------

@router.post("/ui/api/documents/{doc}/analyse")
def analyse(doc: uuid.UUID, body: dict, user=Depends(write("analyst", "ciso"))):
    """Retrieve candidates for every obligation of a document, let the model read them, keep what the checks accept."""
    # analyse(): read obligations — بيسترجع مرشحين لكل التزام ويخلّي الموديل يقراهم ويخزّن المقبول
    if body.get("public_or_synthetic") is not True:
        raise HTTPException(422, "Confirm that the text is public or synthetic. It goes to an external model")
    with psycopg.connect() as db:
        if not db.execute("SELECT 1 FROM kb_documents WHERE id=%s", (doc,)).fetchone():
            raise HTTPException(404, "Unknown document")
        everything = all_clauses(db)
        todo = [c for c in everything if c["doc_id"] == doc and c["obligation"] and not c["ai"]]
        pairs = []
        for c in todo[:MOST]:
            others = [o for o in everything if o["fw"] != c["fw"] and o["obligation"]]
            pairs.append((c, [o for o, _ in rag.search(db, rag.body(c), others, OPTIONS, question=False)]))
    read = mapped = agreed = 0
    dropped, tokens, model = [], [0, 0], None
    for i in range(0, len(pairs), AT_ONCE):
        request, ids = advisor.map_request(pairs[i:i + AT_ONCE])
        try:
            answer, how = ask_model(user, "map", request, str(doc))
        except HTTPException as e:
            if not read:
                raise
            dropped.append(str(e.detail))
            break
        accepted, lost = advisor.map_check(answer, request, ids)
        dropped += lost
        tokens, model = [a + b for a, b in zip(tokens, how["tokens"])], how["model"]
        with psycopg.connect() as db:
            for clause, reading, matches in accepted:
                # the text may have been corrected or rejected while the model was reading
                if not db.execute("UPDATE kb_clauses SET ai=%s WHERE id=%s AND text=%s AND review IS DISTINCT FROM 'rejected' RETURNING id", (Jsonb(dict(reading, model=model)), clause["id"], clause["text"])).fetchone():
                    continue
                read += 1
                for m in matches:
                    opinion = Jsonb(dict(relation=m["relation"], rationale=m["rationale"], note=m["note"], a_quote=reading["quote"], b_quote=m["quote"], model=model))
                    new = db.execute("""INSERT INTO kb_mappings(a,b,relation,rationale,origin,ai) VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT (a,b) DO UPDATE SET ai=EXCLUDED.ai
                                        WHERE kb_mappings.status='proposed' RETURNING origin""", (clause["id"], m["b"], m["relation"], m["rationale"], kb.AI_ORIGIN, opinion)).fetchone()
                    mapped += bool(new and new[0] == kb.AI_ORIGIN)
                    agreed += bool(new and new[0] != kb.AI_ORIGIN)
            record(db, user, "map", str(doc), how, len(accepted), len(lost))
    return dict(read=read, left=len(todo) - read, new_mappings=mapped, rule_mappings_commented=agreed, dropped=dropped, tokens=tokens, model=model)


@router.post("/ui/api/kb/ask")
def ask(body: dict, user=Depends(write("analyst", "riskowner", "ciso", "auditor"))):
    # ask(): answer question — بيدوّر على البنود ويخلّي الموديل يجاوب باستشهادات متحقّقة
    question = str(body.get("question") or "").strip()
    if not 8 <= len(question) <= 300:
        raise HTTPException(422, "Ask a question of 8 to 300 characters")
    with psycopg.connect() as db:
        found = rag.search(db, question, all_clauses(db), 6)
    if not found:
        return dict(answer=[], dropped=0, searched=[], model=None)
    request, ids = advisor.ask_request(question, [c for c, _ in found])
    answer, how = ask_model(user, "ask", request)
    kept, dropped = advisor.ask_check(answer, request, ids)
    with psycopg.connect() as db:
        record(db, user, "ask", "knowledge base", how, len(kept), dropped)
    return dict(answer=kept, dropped=dropped, searched=[dict(id=c["id"], citation=c["citation"], **h) for c, h in found], model=how["model"])


# ---- threat model (M10-02) -------------------------------------------------------------------------------------------------------

@router.post("/ui/api/threat-model/ai")
def threats(body: dict, user=Depends(write("analyst", "riskowner", "ciso"))):
    # threats(): threat model — بيطلب تهديدات من الموديل على رسم الأصول ويخزّن المقبول
    edges = rs.graph(assets)
    request, ids = advisor.threat_request(assets, edges, rs.threats(assets), rs.single_points(assets, edges))
    answer, how = ask_model(user, "threats", request)
    found, points, dropped = advisor.threat_check(answer, request, ids)
    name = lambda k: assets[k]["hostname"]
    with psycopg.connect() as db:
        db.execute("UPDATE ai_suggestions SET status='superseded' WHERE kind IN ('threat','single point') AND status='suggested'")
        for t in found:
            store(db, user, "threat", f"{t['asset'][:8]}:{t['category']}", dict(t, host=name(t["asset"]), via=[name(k) for k in t["via"]]), how)
        for p in points:
            store(db, user, "single point", p["asset"][:8], dict(p, host=name(p["asset"])), how)
        record(db, user, "threats", "asset graph", how, len(found) + len(points), dropped)
    return dict(threats=len(found), single_points=len(points), dropped=dropped, model=how["model"])


@router.post("/ui/api/ai/{sid}/decision")
def decide(sid: uuid.UUID, body: dict, user=Depends(write("analyst", "riskowner", "ciso"))):
    # decide(): accept suggestion — بيقبل أو يرفض اقتراح AI مع ملاحظة
    decision, note = body.get("decision"), str(body.get("note") or "").strip()[:1000]
    if decision not in ("accept", "reject") or not note:
        raise HTTPException(422, "Accept or reject, with a note")
    with psycopg.connect() as db:
        row = db.execute("UPDATE ai_suggestions SET status=%s, decided_by=%s, decided_at=now(), note=%s WHERE id=%s AND status='suggested' AND kind<>'aar' RETURNING kind, subject",
                         (decision + "ed", user, note, sid)).fetchone()
        if not row:
            raise HTTPException(409, "Unknown or already decided")
        audit(db, user, ROLES[user], "ai.suggestion_" + decision + "ed", row[1], dict(id=str(sid), kind=row[0], note=note))
    return dict(status=decision + "ed")


# ---- policy drafts (M08-03) ----------------------------------------------------------------------------------------------------------

@router.post("/ui/api/policies/ai")
def policies(body: dict, user=Depends(write("analyst", "ciso"))):
    # policies(): draft policies — بيخلّي الموديل يكتب سياسات ويتأكد من استشهاداتها ويخزّنها
    with psycopg.connect() as db:
        control = next((c for c in controls(db) if c["id"] == body.get("control_id")), None)
        clauses = all_clauses(db)
    if not control:
        raise HTTPException(404, "Unknown control")
    request, ids = advisor.policy_request(control, clauses)
    answer, how = ask_model(user, "policy", request, control["id"])
    docs, dropped = advisor.policy_check(answer, request, ids)
    with psycopg.connect() as db:
        record(db, user, "policy", control["id"], how, len(docs or []), dropped)
        parent = None
        for p in docs or []:
            pid = uuid.uuid4()
            db.execute("INSERT INTO policy_docs(id,control_id,tier,title,body,clauses,parent,generated_by) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                       (pid, control["id"], p["tier"], p["title"], p["body"], Jsonb(p["clauses"]), parent, f"AI draft, {how['model']}, prompt {how['prompt']}, citations checked by code"))
            parent = pid
    if not docs:
        raise HTTPException(503, "The answer failed the citation check. Use the template instead")
    return dict(created=len(docs), dropped=dropped, model=how["model"])


# ---- after-action review (M12-04) ---------------------------------------------------------------------------------------------------------

@router.post("/ui/api/aar/{incident_id}/ai")
def review(incident_id: str, body: dict, user=Depends(write("analyst", "riskowner", "ciso"))):
    # review(): after-action — بيطلب مراجعة الحادثة من الموديل ويخزّن المسودة لو عدّت الفحص
    with psycopg.connect() as db:
        row = db.execute("SELECT payload, revision FROM receipts WHERE source='BLUE' AND event_id=%s ORDER BY revision DESC LIMIT 1", (incident_id,)).fetchone()
        known = controls(db)
    if not row:
        raise HTTPException(404, "Unknown incident")
    incident, revision = row
    tier = assets[incident["target_asset"]]["criticality_tier"]
    request = advisor.aar_request(incident, tier, rs.score_aar(incident, tier)["levels"], known)
    answer, how = ask_model(user, "aar", request, incident_id)
    draft, dropped = advisor.aar_check(answer, request)
    with psycopg.connect() as db:
        record(db, user, "aar", incident_id, how, bool(draft), dropped)
        if draft:
            store(db, user, "aar", f"{incident_id}:{revision}", draft, how)
    if not draft:
        raise HTTPException(503, "The answer failed the citation check. The facts and rule suggestions stay valid")
    return dict(status="drafted", dropped=dropped, model=how["model"])
