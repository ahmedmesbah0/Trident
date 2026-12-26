"""Fixed-destination counts broker. Accepts only validated metrics or synthetic observations."""

import os
import re
import time
from typing import Literal

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


class Summary(BaseModel):
    model_config = ConfigDict(extra="forbid")
    live_counts: bool = False
    technique: Literal["T1053", "T1071.004", "T1110.003", "unknown"]
    count: int = Field(ge=1, le=12, strict=True)
    features: list[float] = Field(min_length=4, max_length=4)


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
    if not key:
        raise HTTPException(503, "API key missing")
    start = time.perf_counter()
    refs = [f"[E{i + 1}]" for i in range(data.count)]
    if not all(0 <= n <= 100000 for n in data.features):
        raise ValueError
    prompt = (
        "Give a SOC analyst a concise summary of this synthetic observation, one uncertainty and one read-only verification step. No operational changes. Include every evidence marker exactly as written. Do not invent evidence. "
        + descriptions[data.technique]
        + f" Technique {data.technique}. Counts of failures, distinct users, DNS entropy and unusual jobs respectively: {data.features}. Chronological evidence markers: "
        + " ".join(refs)
    )
    if data.live_counts:
        if (
            data.count != 1
            or data.technique != "unknown"
            or not all(n.is_integer() for n in data.features)
        ):
            raise ValueError
        prompt = (
            "Give one brief explanation for a SOC reviewer. The following are anonymized counts from one observation window, not proof of compromise. Cite the aggregate as [E1]. Do not infer identities or the specific trigger. Include a limitation and a read-only check. "
            + f"Events, authentication failures, traffic denials and sessions respectively: {data.features}."
        )
    r = (
        client.post(
            ENDPOINTS[provider],
            headers={"Authorization": "Bearer " + key},
            json={
                "model": model,
                "messages": [{"role": "user", "content": prompt}],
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
    candidate = r["choices"][0]["message"]["content"]
    usage = r["usage"]
    if (
        not isinstance(candidate, str)
        or not candidate.strip()
        or len(candidate) > 4000
        or set(re.findall(r"\[E\d+\]", candidate)) != set(refs)
        or not 0 <= usage["prompt_tokens"] <= 2000
        or not 0 <= usage["completion_tokens"] <= 300
    ):
        raise ValueError
    return dict(
        provider=provider,
        suggestion=candidate,
        model=r.get("model", model),
        tokens=[usage["prompt_tokens"], usage["completion_tokens"]],
        ms=round((time.perf_counter() - start) * 1000),
        prompt="aggregate-1",
    )


def route(data, client):
    first = os.getenv("AI_PROVIDER", "openrouter").lower()
    if first not in ENDPOINTS:
        raise HTTPException(503, "External AI disabled")
    for provider in (first, "gemini" if first == "openrouter" else "openrouter"):
        key = os.getenv(provider.upper() + "_API_KEY")
        model = os.getenv(provider.upper() + "_MODEL") or (
            "openrouter/free" if provider == "openrouter" else None
        )
        if not key or not model:
            continue
        try:
            return complete(data, client, key, model, provider)
        except (
            ValueError,
            TypeError,
            IndexError,
            KeyError,
            AttributeError,
            httpx.HTTPError,
        ):
            continue
    raise HTTPException(503, "No validated provider response")


@app.post("/summary")
def summary(data: Summary):
    with httpx.Client(trust_env=False) as client:
        return route(data, client)
