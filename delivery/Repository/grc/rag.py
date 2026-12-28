# البحث في بنود اللوائح: بحث بالكلمات (BM25) وبحث بالمعنى (embeddings محلي) مع بعض، وكله بيفضل على الجهاز.
"""Hybrid retrieval over the regulatory clauses (SRS M08-02). The R in the RAG pipeline.

Two searches run side by side: BM25 finds the same words, and a local embedding model with pgvector finds the same meaning.
Comparing clause with clause uses both, joined by reciprocal rank fusion. A question from a person uses
meaning first, because people do not use the words of the law. lab/ct/grc-rag-eval.py measured both choices. The model (BAAI/bge-small-en-v1.5, ONNX) runs in this process, so no clause and no
question leaves the machine for retrieval. Without the model or the extension the search is BM25 alone, and says so."""

import hashlib
import os
import threading
from pathlib import Path

import knowledge as kb

FOLDER = Path(os.getenv("EMBED_MODEL_DIR", "/opt/grc/model"))
MODEL, SIZE, BATCH = "BAAI/bge-small-en-v1.5 (local, 384 numbers)", 384, 16
ASK = "Represent this sentence for searching relevant passages: "  # the model was trained with this prefix on questions
_lock, _loaded = threading.Lock(), None


def _load():
    # _load(): load embedder — بيحمّل موديل الـ embedding مرة واحدة أو يفضل BM25 لو مش موجود
    global _loaded
    if _loaded is None:
        try:
            import onnxruntime
            from tokenizers import Tokenizer
            options = onnxruntime.SessionOptions()
            options.intra_op_num_threads = 1
            tok = Tokenizer.from_file(str(FOLDER / "tokenizer.json"))
            tok.enable_truncation(512)
            tok.enable_padding()
            _loaded = (onnxruntime.InferenceSession(str(FOLDER / "model.onnx"), options, providers=["CPUExecutionProvider"]), tok)
        except Exception as e:  # a missing model must never stop the platform
            print("Embedding model not available, search uses BM25 only:", type(e).__name__, flush=True)
            _loaded = ()
    return _loaded


def embed(texts):
    """Unit vectors, one per text, or None without the model."""
    # embed(): text vectors — بيحوّل النصوص لمتجهات وحدة أو None من غير الموديل
    loaded = _load()
    if not loaded:
        return None
    import numpy as np
    session, tok = loaded
    out = []
    with _lock:
        for i in range(0, len(texts), BATCH):
            enc = tok.encode_batch(list(texts[i:i + BATCH]))
            ids = np.array([e.ids for e in enc], dtype=np.int64)
            feed = dict(input_ids=ids, attention_mask=np.array([e.attention_mask for e in enc], dtype=np.int64), token_type_ids=np.zeros_like(ids))
            first = session.run(None, {n.name: feed[n.name] for n in session.get_inputs()})[0][:, 0]
            out += (first / np.linalg.norm(first, axis=1, keepdims=True)).tolist()
    return out


def literal(vector):
    # literal(): vector literal — بيحوّل المتجه لنص تقبله قاعدة البيانات
    return "[" + ",".join(f"{x:.6f}" for x in vector) + "]"


def ready(db):
    """True when pgvector is installed and the model loads. Creates the index table."""
    # ready(): check pgvector — بيتأكد إن pgvector والموديل جاهزين ويعمل جدول الفهرس
    if not db.execute("SELECT 1 FROM pg_extension WHERE extname='vector'").fetchone() or not _load():
        return False
    db.execute(f"CREATE TABLE IF NOT EXISTS kb_vectors (clause_id text PRIMARY KEY, sha text NOT NULL, embedding vector({SIZE}) NOT NULL)")
    return True


def body(clause):
    # body(): clause text — بيجمّع عنوان البند ونصه في سطر واحد
    return clause["title"] + ". " + clause["text"]


def sync(db, clauses):
    """Embed clauses that are new or changed. Uploaded text is searchable by meaning at the next search."""
    # sync(): embed clauses — بيعمل embedding للبنود الجديدة أو المتغيّرة ويخزّنها
    have = dict(db.execute("SELECT clause_id, sha FROM kb_vectors").fetchall())
    sha = {c["id"]: hashlib.sha256((MODEL + body(c)).encode()).hexdigest() for c in clauses}
    todo = [c for c in clauses if have.get(c["id"]) != sha[c["id"]]]
    for c, v in zip(todo, embed([body(c) for c in todo]) if todo else []):
        db.execute("INSERT INTO kb_vectors VALUES (%s,%s,%s::vector) ON CONFLICT (clause_id) DO UPDATE SET sha=EXCLUDED.sha, embedding=EXCLUDED.embedding", (c["id"], sha[c["id"]], literal(v)))
    return len(todo)


def fuse(words, meaning, k=60):
    """Reciprocal rank fusion of two id lists, best first."""
    # fuse(): rank fusion — بيدمج ترتيب النتايج حسب مقلوب رتبة كل نتيجة
    score = {}
    for ranking in (words, meaning):
        for place, i in enumerate(ranking, 1):
            score[i] = score.get(i, 0) + 1 / (k + place)
    return sorted(score, key=lambda i: (-score[i], i))


def order(words, meaning, question):
    # order(): choose order — بيبدأ بالمعنى لو سؤال وإلا يدمج الاتنين
    return meaning + [i for i in words if i not in meaning] if question else fuse(words, meaning)


def by_meaning(db, text, ids, limit):
    # by_meaning(): vector search — بيدوّر بالمعنى عن أقرب المتجهات
    vector = literal(embed([text])[0])
    return db.execute("SELECT clause_id, 1-(embedding <=> %s::vector) FROM kb_vectors WHERE clause_id = ANY(%s) ORDER BY embedding <=> %s::vector LIMIT %s",
                      (vector, list(ids), vector, limit)).fetchall()


def search(db, query, clauses, limit=10, question=True, depth=25):
    """[(clause, how)] best first. `how` says which search found it, at which place."""
    # search(): hybrid retrieval — بيدوّر بالكلمات وبالمعنى ويدمج النتايج
    by = {c["id"]: c for c in clauses}
    words = [i for i, _ in kb.bm25(query, {i: c["title"] + " " + c["text"] for i, c in by.items()})][:depth]
    near = {}
    if by and ready(db):
        sync(db, clauses)
        near = dict(by_meaning(db, (ASK if question else "") + query, by, depth))
    meaning = list(near)
    return [(by[i], dict(words=words.index(i) + 1 if i in words else None, meaning=meaning.index(i) + 1 if i in near else None,
                         cosine=round(near[i], 3) if i in near else None)) for i in order(words, meaning, question)[:limit]]
