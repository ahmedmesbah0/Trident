"""What the external AI costs (E05-01, M01-06). Every call is one row, also a refused or failed one.

AI_DAILY_TOKENS   tokens a UTC day may use. The administrator can change it in the console. 0 turns the external AI off.
AI_PRICE          {"name": model, "in": USD, "out": USD} per million tokens. The lab uses a free model, so this is a
                  reference price that shows what the same work would cost."""

import json
import os
from statistics import median

from .store import now, uid

KIND = "ai_usage"
LARGEST = 2300  # tokens of the largest answer the broker accepts. Reserved before a call, so the limit is never passed.


def limit(db):
    # limit(): the daily token cap — المخزّن في الكونسول، وإلا القيمة الافتراضية من البيئة
    stored = db.get("switch", "ai_budget")
    return stored["tokens"] if stored else int(os.getenv("AI_DAILY_TOKENS", "20000"))


def spent(db, day=None):
    # spent(): sum of tokens used — بيجمع كل التوكنز اللي اتصرفت في يوم واحد
    return sum(sum(r["tokens"]) for r in db.all(KIND) if r["at"].startswith(day or now()[:10]))


def allowed(db, need=LARGEST):
    # allowed(): still room under the cap? — بيتأكد إن لسه فيه مكان قبل ما يسمح بنداء جديد
    return spent(db) + need <= limit(db)


def add(db, module, result, case):
    """`result` is what the broker returned. A blocked call has no provider and no tokens."""
    # add(): record one AI call as a row — بيسجّل كل نداء حتى لو اترفض أو فشل
    db.put(KIND, uid(), dict(
        at=now(), module=module, case=case, provider=result.get("provider"), model=result.get("model"),
        tokens=result.get("tokens") or [0, 0], ms=result.get("ms"),
        outcome="answered" if result.get("suggestion") else result.get("outcome", "no usable answer"),
    ))


def price():
    # price(): reference model price from env — بيرجّع السعر المرجعي لو موجود
    return json.loads(os.getenv("AI_PRICE") or "{}") or None


def cost(tokens, rate):
    # cost(): tokens -> USD — بيحسب تكلفة التوكنز بالدولار حسب السعر
    return (tokens[0] * rate["in"] + tokens[1] * rate["out"]) / 1e6 if rate else None


def summary(db):
    # summary(): per-module usage — بيلخّص الاستهلاك: نداءات، توكنز، زمن، تكلفة
    rate, rows, modules = price(), sorted(db.all(KIND), key=lambda r: r["at"], reverse=True), {}
    for r in rows:
        modules.setdefault(r["module"], []).append(r)
    table = []
    for name, group in modules.items():
        tokens = [sum(r["tokens"][i] for r in group) for i in (0, 1)]
        times = [r["ms"] for r in group if r["ms"]]
        answered = sum(r["outcome"] == "answered" for r in group)
        table.append(dict(
            module=name, calls=len(group), answered=answered, tokens=tokens, ms=round(median(times)) if times else None,
            cost=cost(tokens, rate), each=cost(tokens, rate) / answered if rate and answered else None,
        ))
    return dict(limit=limit(db), today=spent(db), allowed=allowed(db), price=rate, modules=table, last=rows[:20])
