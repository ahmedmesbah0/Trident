# الشرح (XAI): بيبني ملخّص للتنبيه — الفروق عن الخط الأساسي، تقنية ATT&CK، والإجراء المقترح.
import json
import time

import httpx

from .baseline import scores
from .events import names

notes = {
    "T1053": "Scheduler change followed by an unusual job",
    "T1110.003": "Repeated authentication failures before a session",
    "T1071.004": "High entropy DNS followed by second-feed activity",
    "unknown": "Unusual aggregate behavior only",
}


def explain(tech, profile, events, x, llm=None):
    # explain(): build an XAI summary via ablation, optional LLM — بيبني شرح للتنبيه بفروق المعالم ويستعين بالموديل لو متاح
    start = time.perf_counter()
    ids = [e["event_id"] for e in events]
    variants = [x[:i] + [0] + x[i + 1 :] for i in range(len(x))]
    score, *ablated = scores([x] + variants)
    context = dict(
        note=notes[tech],
        technique=tech,
        asset=profile.get("hostname", "unknown"),
        observed=dict(zip(names, x)),
        references=ids,
    )
    reason = "; ".join(
        f"{n} {v:g} vs 0 (score change {score - s:+.3f})"
        for n, v, s in zip(names, x, ablated)
    )
    text = (
        notes[tech]
        + ". Review the cited records and confirm service health. Synthetic baseline, confidence limited."
    )
    result = dict(
        text=text,
        reason=reason,
        context=context,
        model="template",
        prompt="blue-1",
        notes_version="lab-1",
        tokens=[0, 0],
        supported=bool(ids and profile and tech in notes and tech != "unknown"),
    )
    if llm:
        prompt = (
            "Summarize observation and uncertainty only. Cite each reference verbatim. "
            + json.dumps(context)
        )
        try:
            if len(prompt.encode()) > 2000:
                raise ValueError
            r = (
                llm.post(
                    "/api/generate",
                    json=dict(
                        model="llama3.2:1b",
                        prompt=prompt,
                        stream=False,
                        options=dict(num_predict=300, temperature=0),
                    ),
                    timeout=10,
                )
                .raise_for_status()
                .json()
            )
            usage = [r["prompt_eval_count"], r["eval_count"]]
            candidate = r["response"]
            if (
                usage[0] > 2000
                or usage[1] > 300
                or not all(k in candidate for k in ids)
            ):
                raise ValueError
            result.update(suggestion=candidate, model="llama3.2:1b", tokens=usage)
        except (ValueError, KeyError, TypeError, httpx.HTTPError):
            result.update(supported=False, fallback=True)
    result["ms"] = round((time.perf_counter() - start) * 1000, 2)
    return result
