"""Compliance intelligence routes (SRS M08, M09): knowledge base, upload, mappings, gaps, drift, conflicts,
traceability, policy hierarchy and the AI model registry. The logic lives in knowledge.py and the search in rag.py. The
routes here never call an LLM, see assist.py."""

import base64
import hashlib
import uuid

import psycopg
from fastapi import APIRouter, Depends, HTTPException
from psycopg.types.json import Jsonb

import knowledge as kb
import rag
from console import audit, human, rows, write

router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS kb_documents (id uuid PRIMARY KEY, name text, framework text, uploaded_by text, pages int, clauses int,
  obligations int, created_at timestamptz DEFAULT now());
CREATE TABLE IF NOT EXISTS kb_clauses (id text PRIMARY KEY, fw text, ref text, title text, text text, facets jsonb, params jsonb,
  direction text, page int, doc_id uuid, source text, citation text, citation_status text, obligation boolean DEFAULT true);
ALTER TABLE kb_documents ADD COLUMN IF NOT EXISTS sha256 text;
ALTER TABLE kb_clauses ADD COLUMN IF NOT EXISTS review text;
ALTER TABLE kb_clauses ADD COLUMN IF NOT EXISTS reviewed_by text;
ALTER TABLE kb_clauses ADD COLUMN IF NOT EXISTS ai jsonb;
CREATE TABLE IF NOT EXISTS kb_mappings (id bigserial PRIMARY KEY, a text NOT NULL, b text, relation text NOT NULL, rationale text NOT NULL,
  origin text, status text DEFAULT 'proposed', decided_by text, decided_at timestamptz, note text, UNIQUE(a,b));
ALTER TABLE kb_mappings ADD COLUMN IF NOT EXISTS ai jsonb;
CREATE TABLE IF NOT EXISTS org_controls (id text PRIMARY KEY, name text, owner text, implements jsonb, params jsonb, evidence jsonb, provenance text);
CREATE TABLE IF NOT EXISTS kb_conflicts (id bigserial PRIMARY KEY, a text, b text, topic text, status text DEFAULT 'open',
  decision text, note text, decided_by text, decided_at timestamptz, UNIQUE(a,b));
CREATE TABLE IF NOT EXISTS policy_docs (id uuid PRIMARY KEY, control_id text, tier text, title text, body text, clauses jsonb,
  parent uuid, status text DEFAULT 'draft', generated_by text, approved_by text, created_at timestamptz DEFAULT now());
CREATE TABLE IF NOT EXISTS ai_models (name text PRIMARY KEY, owner text, provider text, purpose text, data_categories text,
  data_minimization text, autonomy text, autonomy_limit text, untrusted_input boolean, prompt_injection_controls text,
  pii_leaves_boundary boolean, last_evaluation text, status text, updated_by text, updated_at timestamptz DEFAULT now());
"""
MODELS = [
    dict(name="Local kNN anomaly scorer", owner="Blue", provider="none (in-process)", purpose="Score telemetry windows",
         data_categories="Normalised log counts, no message bodies", data_minimization="Only counts and rates are used",
         autonomy="advisory", autonomy_limit="Scores only. Containment goes through response policy", untrusted_input=False,
         prompt_injection_controls="", pii_leaves_boundary=False, last_evaluation="evaluation-v2.json confusion matrices", status="active"),
    dict(name="Blue external LLM summary router", owner="Blue", provider="OpenRouter, free Nemotron model", purpose="Counts-only explanation of an alert",
         data_categories="Technique ID, public ATT&CK notes, asset tier and four counts", data_minimization="No host name, user, address or log text", autonomy="advisory",
         autonomy_limit="Text only, cannot trigger actions", untrusted_input=True, prompt_injection_controls="Log text is never sent. Only counts",
         pii_leaves_boundary=False, last_evaluation="Live check in evidence/live", status="active"),
    dict(name="GRC deterministic mapper", owner="GRC", provider="none (rules)", purpose="Propose clause mappings, gaps and policy templates",
         data_categories="Public regulatory text, synthetic controls", data_minimization="No personal data", autonomy="advisory",
         autonomy_limit="Proposals only. A human confirms every mapping", untrusted_input=True,
         prompt_injection_controls="Uploaded text is parsed by rules and never executed", pii_leaves_boundary=False,
         last_evaluation="tests/test_knowledge.py", status="active"),
    dict(name="GRC clause embedder", owner="GRC", provider="none (local BAAI/bge-small-en-v1.5)", purpose="Search clauses by meaning (RAG retrieval)",
         data_categories="Regulation text and search questions", data_minimization="Runs on the GRC machine, nothing leaves it", autonomy="advisory",
         autonomy_limit="Orders search results only", untrusted_input=True, prompt_injection_controls="An embedding model cannot follow instructions",
         pii_leaves_boundary=False, last_evaluation="lab/ct/grc-rag-eval.py, recall on the curated mappings", status="active"),
    dict(name="GRC regulatory assistant (LLM)", owner="GRC", provider="OpenRouter, free Nemotron model, through the broker of blue-soc",
         purpose="Read clauses, suggest mappings and threats, draft policies and after-action reviews, answer questions with citations",
         data_categories="Public or synthetic regulation text, control names, roles and tiers, response times",
         data_minimization="No host name, user, address or log text. The broker removes addresses and long numbers", autonomy="advisory",
         autonomy_limit="Drafts and suggestions only. They change no score and no coverage before a person accepts them", untrusted_input=True,
         prompt_injection_controls="Fixed tasks and answer forms, text is passed as data, every quote, citation and number is checked against the source by code",
         pii_leaves_boundary=False, last_evaluation="lab/ct/grc-llm-e2e.py on the live system", status="active"),
    dict(name="Red autonomous attack agent", owner="Red", provider="not selected", purpose="Plan and verify multi-step attacks",
         data_categories="Synthetic lab targets only", data_minimization="Lab data only", autonomy="autonomous", autonomy_limit="",
         untrusted_input=True, prompt_injection_controls="", pii_leaves_boundary=False, last_evaluation="", status="planned"),
]


def init():
    # init(): seed database — بيعمل الجداول ويزرع البنود والروابط والضوابط والموديلات
    with psycopg.connect() as db:
        db.execute("SELECT pg_advisory_xact_lock(4192)")
        db.execute(SCHEMA)
        for c in kb.CLAUSES:
            db.execute("""INSERT INTO kb_clauses(id,fw,ref,title,text,facets,params,direction,page,source,citation,citation_status)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (id) DO UPDATE SET title=EXCLUDED.title, text=EXCLUDED.text,
                facets=EXCLUDED.facets, params=EXCLUDED.params, direction=EXCLUDED.direction, citation=EXCLUDED.citation, citation_status=EXCLUDED.citation_status
                WHERE kb_clauses.source='seed'""",
                       (c["id"], c["fw"], c["ref"], c["title"], c["text"], Jsonb(c["facets"]), Jsonb(c["params"]), c["direction"], None,
                        "seed", c["citation"], c["citation_status"]))
        for a, b, rel, why in kb.MAPPINGS:
            if db.execute("SELECT 1 FROM kb_mappings WHERE a=%s AND b IS NOT DISTINCT FROM %s", (a, b)).fetchone() is None:
                db.execute("INSERT INTO kb_mappings(a,b,relation,rationale,origin) VALUES (%s,%s,%s,%s,'curated seed')", (a, b, rel, why))
        for c in kb.CONTROLS:
            db.execute("""INSERT INTO org_controls VALUES (%s,%s,%s,%s,%s,%s,'synthetic seed') ON CONFLICT DO NOTHING""",
                       (c["id"], c["name"], c["owner"], Jsonb(c["implements"]), Jsonb(c["params"]), Jsonb(c["evidence"])))
        for m in MODELS:
            db.execute("""INSERT INTO ai_models(name,owner,provider,purpose,data_categories,data_minimization,autonomy,autonomy_limit,untrusted_input,
                prompt_injection_controls,pii_leaves_boundary,last_evaluation,status,updated_by) VALUES
                (%(name)s,%(owner)s,%(provider)s,%(purpose)s,%(data_categories)s,%(data_minimization)s,%(autonomy)s,%(autonomy_limit)s,%(untrusted_input)s,
                %(prompt_injection_controls)s,%(pii_leaves_boundary)s,%(last_evaluation)s,%(status)s,'seed') ON CONFLICT (name) DO UPDATE SET
                provider=EXCLUDED.provider, last_evaluation=EXCLUDED.last_evaluation, status=EXCLUDED.status WHERE ai_models.updated_by='seed'""", m)
        sync_conflicts(db)


def all_clauses(db):
    # all_clauses(): fetch clauses — بيرجّع كل البنود اللي مش مرفوضة
    return rows(db, "SELECT * FROM kb_clauses WHERE review IS DISTINCT FROM 'rejected' ORDER BY fw, id")


def sync_conflicts(db):
    # sync_conflicts(): record conflicts — بيسجّل تعارضات الاحتفاظ في الجدول
    for c in kb.conflicts(all_clauses(db)):
        db.execute("INSERT INTO kb_conflicts(a,b,topic) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING", (c["a"], c["b"], c["topic"]))


def controls(db):
    # controls(): fetch controls — بيرجّع كل الضوابط مرتبة
    return rows(db, "SELECT * FROM org_controls ORDER BY id")


def mappings(db):
    # mappings(): fetch mappings — بيرجّع كل الروابط مرتبة
    return rows(db, "SELECT * FROM kb_mappings ORDER BY id")


# ---- knowledge base (M08-01, M08-02) ----------------------------------------------------------------------------------------

@router.get("/ui/api/kb")
def kb_summary(q: str = "", fw: str = "", user=Depends(human())):
    # kb_summary(): KB overview — بيلخّص قاعدة المعرفة والأطر والمستندات والبحث
    with psycopg.connect() as db:
        clauses = all_clauses(db)
        docs = rows(db, "SELECT d.*, (SELECT count(*) FROM kb_clauses c WHERE c.doc_id=d.id AND c.obligation AND c.ai IS NULL AND c.review IS DISTINCT FROM 'rejected') AS unread FROM kb_documents d ORDER BY created_at DESC")
        pool = [c for c in clauses if not fw or c["fw"] == fw]
        found = rag.search(db, q[:300], pool, 25) if q.strip() else None
        engine = "BM25 and " + rag.MODEL if rag.ready(db) else "BM25 only"
    frameworks = [dict(id=k, name=v, clauses=sum(c["fw"] == k for c in clauses), seed=sum(c["fw"] == k and c["source"] == "seed" for c in clauses),
                       uploaded=sum(c["fw"] == k and c["source"] != "seed" for c in clauses)) for k, v in kb.FRAMEWORKS.items()]
    hits = pool[:60] if found is None else [dict(c, found=how) for c, how in found]
    return dict(engine=engine, frameworks=frameworks, documents=docs, hits=hits, total=len(clauses),
                note="Seed clauses are project paraphrases for traceability, not the licensed text. Check the citation against the original.")


@router.post("/ui/api/documents")
def upload(body: dict, user=Depends(write("analyst", "ciso"))):
    # upload(): ingest document — بيقرا المستند ويقسّمه بنود ويقترح روابط ويخزّنهم
    name, content = str(body.get("name", ""))[:200], body.get("content_b64")
    fw = str(body.get("framework", "")).strip()[:40] or "UPLOADED"
    if not name or not isinstance(content, str):
        raise HTTPException(422, "name and content_b64 are required")
    try:
        pages = kb.read_document(name, content)
        parsed = kb.split_clauses(pages)
    except Exception as e:
        raise HTTPException(422, "Cannot read document: " + str(e)[:200])
    if not parsed:
        raise HTTPException(422, "No clauses found. Expected headings such as 'Article 5' or '4.2.1 Title'")
    doc, digest = uuid.uuid4(), hashlib.sha256(base64.b64decode(content)).hexdigest()
    proposals = 0
    with psycopg.connect() as db:
        existing = all_clauses(db)
        db.execute("INSERT INTO kb_documents(id,name,framework,uploaded_by,pages,clauses,obligations,sha256) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)", (doc, name, fw, user, len(pages), len(parsed), sum(c["obligation"] for c in parsed), digest))
        new = []
        for i, c in enumerate(parsed):
            cid = f"{fw}:{c['ref']}" if not any(x["id"] == f"{fw}:{c['ref']}" for x in existing + new) else f"{fw}:{c['ref']}#{str(doc)[:4]}{i}"
            row = dict(c, id=cid, fw=fw, source="upload:" + str(doc), citation=f"{name}, {c['ref']}, page {c['page']}", citation_status="uploaded, cited by page")
            new.append(row)
            db.execute("""INSERT INTO kb_clauses(id,fw,ref,title,text,facets,params,direction,page,doc_id,source,citation,citation_status,obligation)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                       (cid, fw, c["ref"], c["title"], c["text"], Jsonb(c["facets"]), Jsonb(c["params"]), c["direction"], c["page"], doc,
                        row["source"], row["citation"], row["citation_status"], c["obligation"]))
        for row in new:
            if not row["obligation"]:
                continue
            for p in kb.propose(row, existing):
                db.execute("INSERT INTO kb_mappings(a,b,relation,rationale,origin) VALUES (%s,%s,%s,%s,'proposed from upload') ON CONFLICT DO NOTHING",
                           (p["a"], p["b"], p["relation"], p["rationale"]))
                proposals += 1
        sync_conflicts(db)
        audit(db, user, user, "document.ingest", name, dict(document=str(doc), framework=fw, clauses=len(parsed), proposals=proposals, sha256=digest))
    return dict(id=str(doc), sha256=digest, pages=len(pages), clauses=len(parsed), obligations=sum(c["obligation"] for c in parsed), proposals=proposals)


@router.post("/ui/api/clauses/review")
def clause_review(body: dict, user=Depends(write("analyst", "ciso"))):
    """An analyst confirms, corrects or rejects what the parser extracted (PRD-01). Seed clauses are not editable here."""
    # clause_review(): review clause — بيأكّد أو يصحّح أو يرفض بند متقرى من محلّل
    decision, cid = body.get("decision"), body.get("clause_id")
    if decision not in ("confirm", "correct", "reject"):
        raise HTTPException(422, "decision must be confirm, correct or reject")
    new = str(body.get("text") or "").strip()
    if decision == "correct" and not 10 <= len(new) <= 4000:
        raise HTTPException(422, "Corrected text must be 10 to 4000 characters")
    with psycopg.connect() as db:
        row = db.execute("SELECT text,title FROM kb_clauses WHERE id=%s AND source LIKE 'upload:%%' FOR UPDATE", (cid,)).fetchone()
        if not row:
            raise HTTPException(404, "Unknown uploaded clause")
        if decision == "correct":
            db.execute("UPDATE kb_clauses SET text=%s, facets=%s, params=%s, direction=%s, ai=NULL WHERE id=%s",
                       (new, Jsonb(kb.tag_facets(row[1] + " " + new)), Jsonb(kb.extract_params(new)), kb.direction_of(new), cid))
        state = dict(confirm="confirmed", correct="corrected", reject="rejected")[decision]
        db.execute("UPDATE kb_clauses SET review=%s, reviewed_by=%s WHERE id=%s", (state, user, cid))
        if decision != "confirm":  # proposals were built from the old text
            db.execute("UPDATE kb_mappings SET status='rejected', decided_by=%s, decided_at=now(), note=%s WHERE status='proposed' AND (a=%s OR b=%s)",
                       (user, "source clause " + state, cid, cid))
        if decision == "correct":
            others = all_clauses(db)
            fixed = next(c for c in others if c["id"] == cid)
            for p in kb.propose(fixed, [c for c in others if c["fw"] != fixed["fw"]]):
                db.execute("""INSERT INTO kb_mappings(a,b,relation,rationale,origin) VALUES (%s,%s,%s,%s,'proposed from corrected clause') ON CONFLICT (a,b) DO UPDATE
                              SET relation=EXCLUDED.relation, rationale=EXCLUDED.rationale, origin=EXCLUDED.origin, status='proposed', decided_by=NULL, decided_at=NULL, note=NULL, ai=NULL
                              WHERE kb_mappings.status='rejected'""", (p["a"], p["b"], p["relation"], p["rationale"]))
            sync_conflicts(db)
        audit(db, user, user, "clause." + state, cid, dict(before=row[0][:500], after=new[:500]) if decision == "correct" else {})
    return dict(status=state)


# ---- mappings (M09-01, M09-02) -------------------------------------------------------------------------------------------------

@router.get("/ui/api/mappings")
def mapping_list(status: str = "", user=Depends(human())):
    # mapping_list(): list mappings — بيرجّع الروابط والتعارضات مع نص البنود
    with psycopg.connect() as db:
        data = rows(db, "SELECT m.*, ca.citation AS a_citation, ca.text AS a_text, cb.citation AS b_citation, cb.text AS b_text "
                        "FROM kb_mappings m JOIN kb_clauses ca ON ca.id=m.a LEFT JOIN kb_clauses cb ON cb.id=m.b ORDER BY m.id")
        conflict = rows(db, "SELECT k.*, ca.citation AS a_citation, ca.text AS a_text, cb.citation AS b_citation, cb.text AS b_text "
                            "FROM kb_conflicts k JOIN kb_clauses ca ON ca.id=k.a JOIN kb_clauses cb ON cb.id=k.b ORDER BY k.id")
    if status:
        data = [m for m in data if m["status"] == status]
    counts = {r: sum(m["relation"] == r for m in data) for r in kb.RELATIONS}
    return dict(mappings=data, counts=counts, conflicts=conflict)


@router.post("/ui/api/mappings/{mid}/decision")
def mapping_decision(mid: int, body: dict, user=Depends(write("analyst", "riskowner", "ciso"))):
    # mapping_decision(): decide mapping — بيأكد الربط أو بيرفضه وبيسجّل القرار
    decision, relation = body.get("decision"), body.get("relation")
    if decision not in ("confirm", "reject"):
        raise HTTPException(422, "decision must be confirm or reject")
    if relation is not None and relation not in kb.RELATIONS:
        raise HTTPException(422, "Unknown relation")
    with psycopg.connect() as db:
        m = db.execute("SELECT status FROM kb_mappings WHERE id=%s FOR UPDATE", (mid,)).fetchone()
        if not m:
            raise HTTPException(404, "Unknown mapping")
        db.execute("UPDATE kb_mappings SET status=%s, decided_by=%s, decided_at=now(), note=%s, relation=COALESCE(%s,relation) WHERE id=%s",
                   ("confirmed" if decision == "confirm" else "rejected", user, str(body.get("note", ""))[:500], relation, mid))
        audit(db, user, user, "mapping." + decision, str(mid), dict(relation=relation, note=str(body.get("note", ""))[:200]))
    return {"status": decision}


@router.post("/ui/api/conflicts/{cid}/decision")
def conflict_decision(cid: int, body: dict, user=Depends(write("ciso"))):
    # conflict_decision(): adjudicate conflict — بيحكم في تعارض احتفاظ بقرار وسبب مكتوب
    decision = str(body.get("decision", ""))
    if decision not in ("follow_a", "follow_b", "split_by_data_class", "escalate_legal") or not str(body.get("note", "")).strip():
        raise HTTPException(422, "A decision and a written reason are required")
    with psycopg.connect() as db:
        if not db.execute("SELECT 1 FROM kb_conflicts WHERE id=%s FOR UPDATE", (cid,)).fetchone():
            raise HTTPException(404, "Unknown conflict")
        db.execute("UPDATE kb_conflicts SET status='adjudicated', decision=%s, note=%s, decided_by=%s, decided_at=now() WHERE id=%s",
                   (decision, str(body["note"])[:1000], user, cid))
        audit(db, user, user, "conflict.adjudicate", str(cid), dict(decision=decision))
    return {"status": "adjudicated"}


# ---- gaps, drift, traceability (M09-03, M09-04) ----------------------------------------------------------------------------

def red_findings(db):
    # red_findings(): red receipts — بيطلّع فايندنجز الريد من الإيصالات
    return [dict(finding_id=r[0], asset=r[1], cwe=r[2]) for r in db.execute(
        "SELECT event_id, payload->>'target_asset', payload->>'cwe_id' FROM receipts WHERE source='RED' ORDER BY received_at")]


@router.get("/ui/api/gaps")
def gap_report(user=Depends(human())):
    # gap_report(): gaps and drift — بيحسب الفجوات والانحراف ويرجّع التقرير
    with psycopg.connect() as db:
        cl, ct, mp = all_clauses(db), controls(db), mappings(db)
        findings = red_findings(db)
    g = kb.gaps(ct, cl, mp)
    g["drift"] = kb.drift(findings, ct, cl)
    g["method"] = ("A control claims clauses. Confirmed mappings and rule proposals extend the claim to equivalent clauses in other frameworks, AI suggestions only after a person confirmed them. "
                   "Numeric obligations on those clauses are compared with the control's stated parameters. Control parameters are synthetic seed values.")
    return g


@router.get("/ui/api/trace")
def trace(clause: str = "", user=Depends(human())):
    # trace(): traceability chain — بيبني سلسلة التتبّع من البند للضابط للسياسة للدليل
    with psycopg.connect() as db:
        cl, ct, mp = all_clauses(db), controls(db), mappings(db)
        pol = rows(db, "SELECT id, control_id, tier, title, status FROM policy_docs ORDER BY created_at")
        receipts = {r[0]: r[1] for r in db.execute("SELECT source, count(*) FROM receipts GROUP BY source")}
        risk = rows(db, "SELECT r.id, r.asset_id, s.residual FROM risks r JOIN risk_state s ON s.risk_id=r.id ORDER BY s.residual DESC")
        assets_hit = {}
        for src, asset in db.execute("SELECT DISTINCT source, payload->>'target_asset' FROM receipts"):
            assets_hit.setdefault(src, set()).add(asset)
    by = {c["id"]: c for c in cl}
    chosen = [by[clause]] if clause in by else [c for c in cl if any(c["id"] in k["implements"] or c["id"] in kb.related_all(k["implements"], mp) for k in ct)]
    graph = []
    for c in chosen:
        ctls = [k for k in ct if c["id"] in k["implements"] or c["id"] in kb.related_all(k["implements"], mp)]
        for k in ctls:
            docs = [p for p in pol if p["control_id"] == k["id"]]
            ev = [dict(source=s, receipts=receipts.get(s, 0)) for s in k["evidence"]]
            hit = set().union(*(assets_hit.get(s, set()) for s in k["evidence"])) if k["evidence"] else set()
            graph.append(dict(clause=c["id"], citation=c["citation"], control=k["id"], control_name=k["name"], policies=docs, evidence=ev,
                              risks=[r for r in risk if r["asset_id"] in hit][:5], via="direct" if c["id"] in k["implements"] else "mapping"))
    return dict(chain="Clause → Control → Policy/SOP → Red/Blue evidence → Risk register item", rows=graph)


# ---- policies (M08-03) -------------------------------------------------------------------------------------------------------

@router.get("/ui/api/policies")
def policy_list(user=Depends(human())):
    # policy_list(): list policies — بيرجّع وثايق السياسات والضوابط
    with psycopg.connect() as db:
        return dict(policies=rows(db, "SELECT * FROM policy_docs ORDER BY created_at DESC, tier"), controls=controls(db))


@router.post("/ui/api/policies/generate")
def policy_generate(body: dict, user=Depends(write("analyst", "ciso"))):
    # policy_generate(): template policies — بيولّد سياسات بقالب ثابت من غير LLM ويخزّنها
    with psycopg.connect() as db:
        ct = {c["id"]: c for c in controls(db)}
        control = ct.get(body.get("control_id"))
        if not control:
            raise HTTPException(404, "Unknown control")
        made, parent = [], None
        for p in kb.policy_set(control, all_clauses(db)):
            pid = uuid.uuid4()
            db.execute("INSERT INTO policy_docs(id,control_id,tier,title,body,clauses,parent,generated_by) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                       (pid, control["id"], p["tier"], p["title"], p["body"], Jsonb(p["clauses"]), parent, "deterministic template v1, no LLM"))
            parent = pid
            made.append(str(pid))
        audit(db, user, user, "policy.generate", control["id"], dict(documents=made))
    return dict(created=made)


@router.post("/ui/api/policies/{pid}/decision")
def policy_decision(pid: str, body: dict, user=Depends(write("ciso"))):
    # policy_decision(): approve policy — بيوافق أو يرفض وثيقة سياسة
    if body.get("decision") not in ("approve", "reject"):
        raise HTTPException(422, "decision must be approve or reject")
    with psycopg.connect() as db:
        row = db.execute("SELECT status FROM policy_docs WHERE id=%s FOR UPDATE", (pid,)).fetchone()
        if not row:
            raise HTTPException(404, "Unknown document")
        if row[0] != "draft":
            raise HTTPException(409, "Already decided")
        db.execute("UPDATE policy_docs SET status=%s, approved_by=%s WHERE id=%s", ("approved" if body["decision"] == "approve" else "rejected", user, pid))
        audit(db, user, user, "policy." + body["decision"], pid)
    return {"status": body["decision"]}


# ---- AI registry (M08-04) ------------------------------------------------------------------------------------------------------

@router.get("/ui/api/ai-models")
def models(user=Depends(human())):
    # models(): list models — بيرجّع سجل الموديلات مع فجوات كل واحد
    with psycopg.connect() as db:
        data = rows(db, "SELECT * FROM ai_models ORDER BY owner, name")
    for m in data:
        m["gaps"] = kb.model_gaps(m)
    return dict(models=data, rule="Gaps are derived only from the stated fields. An empty field is reported, never assumed.")


@router.post("/ui/api/ai-models")
def model_upsert(body: dict, user=Depends(write("analyst", "ciso"))):
    # model_upsert(): save model — بيتحقّق من سجل الموديل ويحفظه ويرجّع فجواته
    text = ("name", "owner", "provider", "purpose", "data_categories", "data_minimization", "autonomy", "autonomy_limit",
            "prompt_injection_controls", "last_evaluation", "status")
    flags = ("untrusted_input", "pii_leaves_boundary")
    if not str(body.get("name", "")).strip() or body.get("autonomy") not in ("advisory", "human-approval", "autonomous") \
            or body.get("status") not in ("active", "disabled", "planned") or any(not isinstance(body.get(f), bool) for f in flags):
        raise HTTPException(422, "Invalid model record")
    vals = {k: str(body.get(k, ""))[:500] for k in text} | {f: body[f] for f in flags}
    with psycopg.connect() as db:
        db.execute("""INSERT INTO ai_models(name,owner,provider,purpose,data_categories,data_minimization,autonomy,autonomy_limit,untrusted_input,
            prompt_injection_controls,pii_leaves_boundary,last_evaluation,status,updated_by) VALUES
            (%(name)s,%(owner)s,%(provider)s,%(purpose)s,%(data_categories)s,%(data_minimization)s,%(autonomy)s,%(autonomy_limit)s,%(untrusted_input)s,
            %(prompt_injection_controls)s,%(pii_leaves_boundary)s,%(last_evaluation)s,%(status)s,%(u)s)
            ON CONFLICT (name) DO UPDATE SET owner=EXCLUDED.owner, provider=EXCLUDED.provider, purpose=EXCLUDED.purpose, data_categories=EXCLUDED.data_categories,
            data_minimization=EXCLUDED.data_minimization, autonomy=EXCLUDED.autonomy, autonomy_limit=EXCLUDED.autonomy_limit, untrusted_input=EXCLUDED.untrusted_input,
            prompt_injection_controls=EXCLUDED.prompt_injection_controls, pii_leaves_boundary=EXCLUDED.pii_leaves_boundary,
            last_evaluation=EXCLUDED.last_evaluation, status=EXCLUDED.status, updated_by=EXCLUDED.updated_by, updated_at=now()""", vals | {"u": user})
        audit(db, user, user, "ai_model.upsert", vals["name"], dict(gaps=kb.model_gaps(vals)))
    return {"status": "saved", "gaps": kb.model_gaps(vals)}
