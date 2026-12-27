"""Runs inside CT 4114 as user grc. Measures the retrieval of the RAG pipeline on its own, without the LLM.

Set 1: the reviewed cross-framework mappings. One side is the query, the other side must be among the first 4 candidates,
because the model is shown 4. Set 2: questions in everyday words, written by the project team together with the expected
clauses. The order
for questions (meaning first) was chosen after a first run on these sets. Both are small and written by the project, so the result compares the searches and is no general claim."""
import os, sys
sys.path.insert(0, "/opt/grc")
import psycopg
import knowledge as kb, rag

QUESTIONS = [
    ("How fast do we have to tell the regulator that customer records leaked?", {"GDPR:Art. 33", "PDPL:Breach notification"}),
    ("How long do we keep records of who did what on the servers?", {"PCI-DSS:10.5.1", "NIST80053:AU-11"}),
    ("Can a customer ask us to wipe their information?", {"GDPR:Art. 17", "PDPL:Data subject rights"}),
    ("How quickly must a serious software hole be fixed?", {"PCI-DSS:6.3.3", "ISO27001:A.8.8", "NIST80053:RA-5"}),
    ("Do administrators need a second step when they log in?", {"PCI-DSS:8.4.2", "NIST80053:IA-2", "ISO27001:A.8.5"}),
    ("Should we hire ethical hackers to try to break in?", {"PCI-DSS:11.4", "NIST80053:CA-8"}),
    ("What do we do once an attack is under way?", {"ISO27001:A.5.26", "NIST80053:IR-4", "PCI-DSS:12.10", "ISO27001:A.5.24"}),
    ("Who watches for strange behaviour on the network?", {"ISO27001:A.8.16", "NIST80053:SI-4", "NIST80053:AU-6"}),
    ("Are we allowed to collect more information than we need?", {"GDPR:Art. 5(1)(c)", "PDPL:Processing conditions", "GDPR:Art. 25"}),
    ("How do we work out how likely and how bad a threat is?", {"NIST80030:Sec. 3.2", "NIST80053:RA-3", "ISO27001:6.1.2"}),
]


def place(ranking, wanted):
    # place(): first match — بيرجّع ترتيب أول نتيجة مطلوبة لو موجودة
    return next((n for n, i in enumerate(ranking, 1) if i in wanted), None)


with psycopg.connect() as db:
    if not rag.ready(db):
        sys.exit("FAIL the embedding model or pgvector is missing")
    names = ("id", "fw", "title", "text")
    clauses = [dict(zip(names, r)) for r in db.execute("SELECT id,fw,title,text FROM kb_clauses WHERE source='seed' ORDER BY id")]
    by = {c["id"]: c for c in clauses}
    everything = [dict(zip(names, r)) for r in db.execute("SELECT id,fw,title,text FROM kb_clauses WHERE review IS DISTINCT FROM 'rejected'")]
    print("embedded now:", rag.sync(db, everything), "of", len(everything))
    missing = {i for _, w in QUESTIONS for i in w} - set(by)
    if missing:
        print("not loaded, ignored:", sorted(missing))
    sets = {"reviewed mappings": [(rag.body(by[a]), {b}, [c for c in clauses if c["fw"] != by[a]["fw"]], "") for a, b, *_ in kb.MAPPINGS if b],
            "everyday questions": [(q, w, clauses, rag.ASK) for q, w in QUESTIONS]}
    totals = {}
    for title, cases in sets.items():
        print(f"\n{title}, {len(cases)} queries\n{'search':22}{'in first 4':>12}{'first place':>13}{'MRR':>8}")
        found = {"BM25 (words)": [], "embeddings (meaning)": [], "both, fused": [], "as used": []}
        for query, wanted, pool, prefix in cases:
            words = [i for i, _ in kb.bm25(query, {c["id"]: c["title"] + " " + c["text"] for c in pool})]
            near = [i for i, _ in rag.by_meaning(db, prefix + query, [c["id"] for c in pool], 25)]
            for name, ranking in zip(found, (words, near, rag.fuse(words[:25], near), rag.order(words[:25], near, bool(prefix)))):
                found[name].append(place(ranking, wanted))
        for name, places in found.items():
            hit = sum(p is not None and p <= 4 for p in places)
            totals[title, name] = hit
            print(f"{name:22}{hit:>7}/{len(places):<4}{sum(p == 1 for p in places):>13}{sum(1 / p for p in places if p) / len(places):>8.2f}")
print("\nRESULT", "PASS" if all(totals[t, "as used"] >= totals[t, "BM25 (words)"] for t in sets) else "CHECK", "(the search in use finds at least as much as words alone)")
