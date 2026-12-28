"""Notes for one alert: MITRE ATT&CK knowledge and the GRC tier (M06-04).

The search is BM25 over a small reviewed file. The input is a technique ID, a tier and four counts, so the AI broker can
repeat the same search by itself and no log text has to leave the SOC."""

import json
import re
from collections import Counter
from math import log
from pathlib import Path

LIBRARY = json.loads((Path(__file__).parent / "attack.json").read_text(encoding="utf-8"))
NOTES, TIERS = LIBRARY["notes"], {int(k): v for k, v in LIBRARY["tiers"].items()}
KNOWN = sorted({n["technique"] for n in NOTES})
COUNTS = ("events", "failures", "denials", "sessions")
# Words for a case without a technique. An event count alone says nothing about the behaviour.
MEANING = {"failures": "failed log-ons accounts password", "denials": "blocked connections firewall", "sessions": "log-ons remote accounts hosts"}
STOP = set("a an and are as at by for from his in is it not of on or so that the then this to was were which who with".split())


def words(text):
    # words(): tokenize lowercased text minus stopwords — بيقطّع النص لكلمات ويشيل الحشو
    return [w for w in re.findall(r"[a-z0-9]+(?:-[a-z]+)?", text.lower()) if w not in STOP]


DOCS = [Counter(words(n["name"] + " " + n["text"])) for n in NOTES]
LENGTH = sum(d.total() for d in DOCS) / len(DOCS)


def bm25(query, doc):
    # bm25(): BM25 relevance score of a doc for a query — بيحسب درجة تطابق النوتة مع الاستعلام
    score = 0
    for w in set(query):
        n = sum(w in d for d in DOCS)
        if doc[w]:
            score += log(1 + (len(DOCS) - n + 0.5) / (n + 0.5)) * doc[w] * 2.2 / (doc[w] + 1.2 * (0.25 + 0.75 * doc.total() / LENGTH))
    return score


def search(technique, counts):
    """The notes of one technique, best match first. Without a known technique the counts are the query, and the technique
    that fits best is returned as a possible one."""
    # search(): rank technique notes, or guess a technique from counts — بيرتب نوتات التقنية أو يخمّنها من الأرقام
    query = [w for name, n in zip(COUNTS, counts) if n for w in words(MEANING.get(name, ""))]
    scored = [dict(n, score=round(bm25(query, d), 2), possible=technique not in KNOWN) for n, d in zip(NOTES, DOCS)]
    if technique not in KNOWN:
        total = Counter()
        for n in scored:
            total[n["technique"]] += n["score"]
        technique, best = total.most_common(1)[0]
        if not best:
            return []
    return sorted((n for n in scored if n["technique"] == technique), key=lambda n: -n["score"])


def subject(case):
    """What the search and the broker may know about a case."""
    # subject(): technique, asset tier and counts the AI may see — بيطلع اللي مسموح للذكاء الاصطناعي يعرفه عن الحالة
    tiers = [e["criticality_tier"] for e in case["evidence"] if e.get("criticality_tier") in TIERS]
    return dict(
        technique=case.get("technique") if case.get("technique") in KNOWN else "unknown",
        tier=min(tiers, default=None),  # the most important asset decides
        counts=[case["metrics"][k] for k in COUNTS],
    )


def brief(case):
    """Shown on every case page, without any AI."""
    # brief(): case notes and GRC handling, no AI involved — بيجمّع نوتات الحالة وخطوة التعامل من غير ذكاء اصطناعي
    about = subject(case)
    return dict(about, notes=search(about["technique"], about["counts"]), handling=TIERS.get(about["tier"], "No current GRC tier for this asset. Every action waits for a person."))
