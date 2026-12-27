# الوسيط اللي بيكلّم الـ AI: بيبعت تقنية ودرجة وأرقام بس، عمره ما بيبعت نص لوج أو اسم أو عنوان.
"""Fixed-destination AI broker. It accepts a technique ID, a tier and counts, never text.

The notes in a prompt come from the reviewed file in this package, so a caller cannot put a log line, a name or an
address into it. An answer counts only when it cites what it was given and names no other technique."""

import os
import re
import time
from typing import Annotated, ClassVar, Literal

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from .triage import KNOWN, TIERS, search

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


MARK = re.compile(r"\[([EN]\d+)\]")


class Rejected(ValueError):
    """The provider answered and charged tokens, but the answer cannot be used."""

    def __init__(self, tokens):
        # __init__(): store tokens spent on a rejected answer — بيحفظ عدد التوكنز اللي اتصرفت على رد مرفوض
        super().__init__("answer rejected")
        self.tokens = tokens


class Summary(BaseModel):
    """Fixture mode only, for the synthetic observations of the demo."""

    model_config = ConfigDict(extra="forbid")
    system: ClassVar[str] = "You are a SOC assistant."
    technique: Literal["T1053", "T1071.004", "T1110.003", "unknown"]
    count: int = Field(ge=1, le=12, strict=True)
    features: list[float] = Field(min_length=4, max_length=4)

    def prompt(self):
        # prompt(): build the fixture prompt with markers — بيركّب نص الطلب بتاع الديمو بالعلامات
        if not all(0 <= n <= 100000 for n in self.features):
            raise ValueError
        return (
            "Give a SOC analyst a concise summary of this synthetic observation, one uncertainty and one read-only verification step. No operational changes. Include every evidence marker exactly as written. Do not invent evidence. "
            + descriptions[self.technique]
            + f" Technique {self.technique}. Counts of failures, distinct users, DNS entropy and unusual jobs respectively: {self.features}. Chronological evidence markers: "
            + " ".join(f"[E{i + 1}]" for i in range(self.count))
        )

    def usable(self, text):
        # usable(): check all evidence markers present — بيتأكد إن كل علامات الأدلة موجودة
        return set(MARK.findall(text)) == {f"E{i + 1}" for i in range(self.count)}


class Brief(BaseModel):
    """One live alert (M06-04). The broker looks the notes up by itself."""

    model_config = ConfigDict(extra="forbid")
    technique: Literal[(*KNOWN, "unknown")]
    tier: Literal[1, 2, 3, 4] | None
    counts: list[Annotated[int, Field(ge=0, le=100000, strict=True)]] = Field(min_length=4, max_length=4)

    def notes(self):
        # notes(): look up notes for the technique — بيجيب الملاحظات الخاصة بالتكنيك
        found = search(self.technique, self.counts)
        texts = [f"{n['technique']} {n['name']}, {n['kind']}: {n['text']}" for n in found]
        return texts + ([TIERS[self.tier]] if self.tier else []), {n["technique"] for n in found}

    def prompt(self):
        # prompt(): build the live-alert prompt — بيركّب نص الطلب للتنبيه الحقيقي
        texts, _ = self.notes()
        events, failures, denials, sessions = self.counts
        sure = "A correlation rule matched this technique." if self.technique != "unknown" else "No rule matched. The technique in the notes is only a possible fit."
        return (
            f"[E1] One alert: {events} events, {failures} authentication failures, {denials} denied connections, {sessions} sessions. {sure}\n"
            + "\n".join(f"[N{i + 1}] {t}" for i, t in enumerate(texts))
        )

    system: ClassVar[str] = (
        "You help a SOC analyst. The user message holds one fact [E1] and notes [N1], [N2] and so on. Answer in your own words with exactly three lines and nothing else:\n"
        "Seen: one sentence about the counts, ending with [E1]\n"
        "Meaning: one or two sentences on what this could be and how important the asset is, each ending with the marker of the note it uses. Say that it is not proven.\n"
        "Check: one or two read-only steps for this alert, each ending with the marker of the note it uses.\n"
        "Never copy a note word for word, never repeat these instructions, and name no user, host or address."
    )

    def usable(self, text):
        # usable(): validate the three-line answer shape — بيتأكد إن الرد تلات سطور بالشكل الصح
        texts, techniques = self.notes()
        marks = set(MARK.findall(text))
        given = {f"N{i + 1}" for i in range(len(texts))}
        named = set(re.findall(r"T\d{4}(?:\.\d{3})?", text))
        # A parent such as T1110 is not wrong for T1110.003.
        known = techniques | {t.split(".")[0] for t in techniques}
        lines = [w.split(":")[0].strip() for w in text.splitlines() if w.strip()]
        if lines != ["Seen", "Meaning", "Check"] or any(t.split(": ", 1)[-1] in text for t in texts):
            return False  # wrong form, or a note copied as a whole
        return "E1" in marks and marks <= given | {"E1"} and (not given or bool(marks & given)) and named <= known


descriptions = {
    "T1053": "A scheduler change preceded a job.",
    "T1071.004": "A DNS event preceded a connection on a second feed.",
    "T1110.003": "Failed logins preceded a session.",
    "unknown": "An anomaly score crossed the review threshold.",
}


ENDPOINTS = {
    "openrouter": "https://openrouter.ai/api/v1/chat/completions",
    "gemini": "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
}


def complete(data, client, key, model, provider="openrouter"):
    # complete(): call provider and validate the answer — بينده على مزوّد الذكاء ويتأكد من الرد
    if not key:
        raise HTTPException(503, "API key missing")
    start = time.perf_counter()
    r = (
        client.post(
            ENDPOINTS[provider],
            headers={"Authorization": "Bearer " + key},
            json={
                "model": model,
                "messages": [{"role": "system", "content": data.system}, {"role": "user", "content": data.prompt()}],
                "max_tokens": 300,
                "temperature": 0,
                # reasoning models would spend the whole token budget thinking and return no text
                **({"reasoning": {"enabled": False}} if provider == "openrouter" else {}),
            },
            timeout=float(os.getenv("AI_TIMEOUT", "5")),
        )
        .raise_for_status()
        .json()
    )
    usage = [r["usage"]["prompt_tokens"], r["usage"]["completion_tokens"]]
    if not all(type(n) is int and 0 <= n < 10**6 for n in usage):
        raise ValueError
    candidate = r["choices"][0]["message"]["content"]
    if isinstance(candidate, str):
        candidate = candidate.strip()
        half = len(candidate) // 2
        if candidate[:half].strip() == candidate[half:].strip():
            candidate = candidate[:half].strip()  # the free model sometimes writes its whole answer twice
    if (
        not isinstance(candidate, str)
        or not 0 < len(candidate.strip()) <= 4000
        or usage[0] > 2000
        or usage[1] > 300
        or not data.usable(candidate)
    ):
        raise Rejected(usage)
    return dict(
        provider=provider,
        suggestion=candidate,
        model=r.get("model", model),
        tokens=usage,
        ms=round((time.perf_counter() - start) * 1000),
        prompt="brief-3" if isinstance(data, Brief) else "aggregate-1",
    )


def route(data, client):
    # route(): try providers in order with fallback — بيجرّب المزوّدين واحد ورا التاني لو فشل
    first = os.getenv("AI_PROVIDER", "openrouter").lower()
    if first not in ENDPOINTS:
        raise HTTPException(503, "External AI disabled")
    spent, start = [0, 0], time.perf_counter()
    for provider in (first, "gemini" if first == "openrouter" else "openrouter"):
        key = os.getenv(provider.upper() + "_API_KEY")
        model = os.getenv(provider.upper() + "_MODEL") or (
            "openrouter/free" if provider == "openrouter" else None
        )
        if not key or not model:
            continue
        try:
            answer = complete(data, client, key, model, provider)
            answer["tokens"] = [a + b for a, b in zip(spent, answer["tokens"])]
            return answer
        except Rejected as exc:
            spent = [a + b for a, b in zip(spent, exc.tokens)]
        except (
            ValueError,
            TypeError,
            IndexError,
            KeyError,
            AttributeError,
            httpx.HTTPError,
        ):
            continue
    raise HTTPException(503, dict(error="No validated provider response", tokens=spent, ms=round((time.perf_counter() - start) * 1000)))


@app.post("/summary")
@app.post("/brief")
def summary(data: Brief | Summary):
    # summary(): endpoint dispatching to the broker — نقطة الدخول اللي بتبعت للوسيط
    with httpx.Client(trust_env=False) as client:
        return route(data, client)
