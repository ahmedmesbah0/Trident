# بيحدّد إيه اللي الـ GRC يبعته للـ AI وإيه اللي يقبله من الرد: الموديل يقترح، الكود يتأكد، والشخص هو اللي بيقرّر.
"""What GRC sends to the AI broker and which part of an answer it accepts. Pure functions, no database.

The model reads and drafts, code checks, a person decides (SRS A-03, M09-02). An entry without a valid citation, with a
quote that is not in the source or with a number that no source contains is dropped before anyone sees it."""

import json
import os
import re
import ssl
import urllib.error
import urllib.request

import knowledge as kb


class Unavailable(RuntimeError):
    def __init__(self, status, reason):
        # __init__(): keep status — بيخزّن كود الحالة وسبب إن الوسيط مش متاح
        super().__init__(reason)
        self.status = status


def call(task, data, subject=""):
    """Returns (answer, how). GRC knows only the broker of blue-soc. The provider key is not on this machine."""
    # call(): broker request — بيبعت الطلب لوسيط الـ AI ويرجّع الرد أو يرمي خطأ
    url, token = os.getenv("AI_URL"), os.getenv("AI_TOKEN")
    if not url or not token:
        raise Unavailable(503, "No AI broker is configured")
    if not url.startswith("https://"):
        raise Unavailable(503, "The AI broker needs HTTPS")
    req = urllib.request.Request(f"{url}/task/{task}", json.dumps(dict(data=data, subject=subject)).encode(), {"Content-Type": "application/json", "Authorization": "Bearer " + token})
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=os.getenv("AI_CA") or None)))
        with opener.open(req, timeout=100) as r:
            got = json.load(r)
    except urllib.error.HTTPError as e:
        try:
            reason = json.load(e)["detail"]
        except (ValueError, KeyError, TypeError):
            reason = "The AI broker refused the request"
        raise Unavailable(e.code if e.code in (403, 413, 429) else 503, str(reason))
    except (OSError, ValueError):
        raise Unavailable(503, "The AI broker does not answer")
    return got.pop("answer"), got


# ---- checks ------------------------------------------------------------------------------------------------------------

def flat(text):
    # flat(): normalize text — بيوحّد النص ويشيل الزيادات والعلامات علشان المقارنة
    return re.sub(r"\s+", " ", text.translate(str.maketrans("“”‘’–—", "\"\"''--"))).strip(" .\"'").lower()


def quoted(quote, source):
    """The words are really in the source, and there are enough of them to mean something."""
    # quoted(): quote in source — بيتأكد إن الاقتباس فعلاً موجود في المصدر وكفاية كلمات
    return len(quote.split()) >= 3 and flat(quote) in flat(source)


NAMES = {w: str(i) for i, w in enumerate("zero one two three four five six seven eight nine ten eleven twelve".split())}


def numbers(text):
    # numbers(): collect numbers — بيجمّع الأعداد المكتوبة بالأرقام أو بالحروف
    return set(re.findall(r"\d+(?:\.\d+)?", text)) | {NAMES[w] for w in re.findall(r"[a-z]+", text.lower()) if w in NAMES}


def invented(text, source):
    """Digits in the text that no source contains."""
    # invented(): fabricated digits — بيطلّع الأرقام اللي في النص ومفيش مصدر فيه
    return set(re.findall(r"\d+(?:\.\d+)?", text)) - numbers(source)


def bare(text):
    """Citations stand in their own field, so ids in brackets are taken out of the sentence."""
    # bare(): strip citations — بيشيل أرقام الاستشهاد اللي بين الأقواس من الجملة
    return re.sub(r"\s*[\[(][ACKF]\d+(?:\s*(?:,|;|and)\s*[ACKF]\d+)*[\])]", "", text).strip()


def named(text, ids):
    """The model writes C1 or K2 in a reason. A reader needs the name of the clause."""
    # named(): expand ids — بيحوّل اختصارات زي C1 و K2 لأسماء البنود الحقيقية
    return re.sub(r"\b[CK]\d+\b", lambda m: ids[m[0]]["id"] if m[0] in ids else m[0], text).strip()


def cited(entries, sources, more=""):
    """Entries whose citations all exist and whose numbers are in the cited sources. Returns (kept, dropped)."""
    # cited(): keep valid cites — بيسيب بس المدخلات اللي استشهاداتها وأرقامها كلها صح
    kept = []
    for e in entries:
        cites = list(dict.fromkeys(c.strip("[] ") for c in e["cites"]))
        text = bare(e["text"])
        if text and cites and all(c in sources for c in cites) and not invented(text, " ".join(sources[c] for c in cites) + " " + more):
            kept.append(dict(e, text=text, cites=cites))
    return kept, len(entries) - len(kept)


# ---- regulation reading and mapping (M08-02, M09-01, M09-02) ------------------------------------------------------------

def map_request(pairs):
    """pairs: [(clause, [candidates])]. Short ids keep the prompt small and make a made-up id visible."""
    # map_request(): build prompt — بيجهّز الطلب للموديل باختصارات قصيرة للبنود
    ids, data, n = {}, [], 0
    for i, (clause, candidates) in enumerate(pairs, 1):
        ids[f"C{i}"], options = clause, []
        for c in candidates:
            n += 1
            ids[f"K{n}"] = c
            options.append(dict(id=f"K{n}", framework=c["fw"], text=c["title"] + ". " + c["text"]))
        data.append(dict(id=f"C{i}", text=clause["title"] + ". " + clause["text"], candidates=options))
    return dict(clauses=data), ids


def map_check(answer, request, ids):
    """[(clause, reading, [match])] and the reasons for everything that was dropped."""
    # map_check(): validate mapping — بيتأكد من قراءة الموديل والروابط ويسقط أي غلط
    allowed = {c["id"]: {k["id"] for k in c["candidates"]} for c in request["clauses"]}
    out, dropped, seen = [], [], set()
    for r in answer["clauses"]:
        key = r["clause"].strip("[] ")
        if key not in allowed or key in seen:
            dropped.append(f"{key}: unknown or repeated clause")
            continue
        clause = ids[key]
        source = clause["title"] + ". " + clause["text"]
        if not quoted(r["quote"], source) or invented(r["obligation"] + " " + r["deadline"], source):
            dropped.append(f"{clause['id']}: the quote or a number is not in the clause")
            continue
        seen.add(key)
        matches, used = [], set()
        for m in r["matches"]:
            k = m["candidate"].strip("[] ")
            if k not in allowed[key] or k in used:
                dropped.append(f"{clause['id']}: unknown candidate")
                continue
            other = ids[k]
            text = other["title"] + ". " + other["text"]
            if not quoted(m["candidate_quote"], text) or len(m["rationale"].split()) < 6 or invented(re.sub(r"\b[CK]\d+\b", "", m["rationale"]), source + " " + text):
                dropped.append(f"{clause['id']} to {other['id']}: quote, reason or number not supported")
                continue
            relation, note = m["relation"], ""
            differ = [k for k in set(clause["params"]) | set(other["params"]) if clause["params"].get(k) != other["params"].get(k)]
            if relation != "Partially Overlapping" and (differ or clause["direction"] != other["direction"]):
                relation, note = "Partially Overlapping", f"The model said {m['relation']}. Code lowered it, because the numeric limits or the direction differ."
            used.add(k)
            matches.append(dict(b=other["id"], relation=relation, rationale=named(m["rationale"], ids), quote=m["candidate_quote"], note=note))
        out.append((clause, dict(obligation=r["obligation"].strip(), who=r["who"].strip(), deadline=r["deadline"].strip(), quote=r["quote"]), matches))
    return out, dropped


# ---- threat model (M10-02) -------------------------------------------------------------------------------------------------

NEUTRAL = {"fortigate": "perimeter firewall", "cisco": "network switch", "dc": "domain controller", "siem": "security monitoring", "grc": "governance platform",
           "client": "workstation", "linux": "Linux server", "web": "web application", "chatbot": "AI chatbot", "management": "management host"}


def threat_request(assets, edges, threats, points):
    """Roles, tiers and dependencies. No host name, address or owner."""
    # threat_request(): neutral graph — بيجهّز رسم الأصول من غير أسماء ولا عناوين
    ids = {f"A{i}": key for i, key in enumerate(assets, 1)}
    back = {v: k for k, v in ids.items()}
    needs, known = {}, {}
    for e in edges:
        needs.setdefault(back[e["source"]], set()).add(back[e["target"]])
    for t in threats:
        known.setdefault(back[t["asset"]], []).append(t["category"])
    return dict(assets=[dict(id=i, role=NEUTRAL.get(assets[k]["role"], assets[k]["role"]), tier=assets[k]["criticality_tier"]) for i, k in ids.items()],
                needs={k: sorted(v) for k, v in needs.items()}, known=known, single_points=[back[p["asset"]] for p in points]), ids


def threat_check(answer, request, ids):
    # threat_check(): validate threats — بيتأكد إن مسارات التهديد موجودة ويسقط المفبرك
    linked = {frozenset((a, b)) for a, targets in request["needs"].items() for b in targets}
    threats, points, dropped, seen = [], [], 0, {(a, c) for a, cs in request["known"].items() for c in cs}
    for t in answer["threats"]:
        path = [p.strip("[] ") for p in t["via"]]
        if (t["asset"] not in ids or (t["asset"], t["category"]) in seen or len(path) < 2 or path[-1] != t["asset"]
                or any(frozenset(p) not in linked for p in zip(path, path[1:])) or invented(t["threat"], "")):
            dropped += 1
            continue
        seen.add((t["asset"], t["category"]))
        threats.append(dict(asset=ids[t["asset"]], category=t["category"], threat=t["threat"], via=[ids[p] for p in path], check=t["check"]))
    done = set()
    for p in answer["single_points"]:
        if p["asset"] in request["single_points"] and p["asset"] not in done:
            done.add(p["asset"])
            points.append(dict(asset=ids[p["asset"]], impact=p["impact"], advice=p["advice"]))
        else:
            dropped += 1
    return threats, points, dropped


# ---- policy drafts (M08-03) ----------------------------------------------------------------------------------------------------

def strictest(clauses):
    # strictest(): tightest limits — بيطلّع أصرم حد رقمي عبر كل البنود
    limits = {}
    for c in clauses:
        for k, (op, v) in c["params"].items():
            limits[k] = [op, v] if k not in limits else [op, min(limits[k][1], v) if op == "<=" else max(limits[k][1], v)]
    return limits


def policy_request(control, clauses):
    # policy_request(): build policy prompt — بيجهّز طلب السياسة للموديل بالبنود والحدود
    used = [c for c in clauses if c["id"] in control["implements"]]
    ids = {f"C{i}": c for i, c in enumerate(used, 1)}
    return dict(control=control["name"], owner=control["owner"], strictest={k: f"{op} {v}" for k, (op, v) in strictest(used).items()},
                clauses=[dict(id=i, framework=c["fw"], text=c["title"] + ". " + c["text"]) for i, c in ids.items()]), ids


def policy_check(answer, request, ids):
    """The three documents, or None when a tier has nothing left."""
    # policy_check(): validate policy — بيتأكد من استشهادات الوثايق التلاتة ويطلّعها
    sources, limits = {c["id"]: c["text"] for c in request["clauses"]}, " ".join(request["strictest"].values())
    tiers, dropped = {}, 0
    for tier in ("executive", "standard", "procedure"):
        tiers[tier], lost = cited(answer[tier], sources, limits)
        dropped += lost
    if not all(tiers.values()):
        return None, dropped
    cite = lambda e: "[" + "; ".join(ids[c]["citation"] for c in e["cites"]) + "]"
    clauses = lambda t: sorted({ids[c]["id"] for e in tiers[t] for c in e["cites"]})
    name = request["control"]
    return [dict(tier="Executive Governance Policy", title="Policy: " + name, body="\n".join(f"{e['text']} {cite(e)}" for e in tiers["executive"]), clauses=clauses("executive")),
            dict(tier="Tactical Control Standard", title="Standard: " + name, body="\n".join(f"- {e['text']} {cite(e)}" for e in tiers["standard"]), clauses=clauses("standard")),
            dict(tier="Operational SOP", title="SOP: " + name, body="\n".join(f"{n}. {re.sub(r'^[0-9]+[.)] *', '', e['text'])} {cite(e)}" for n, e in enumerate(tiers["procedure"], 1)), clauses=clauses("procedure"))], dropped


# ---- after-action review (M12-04) -------------------------------------------------------------------------------------------------

def aar_request(incident, tier, levels, controls):
    """Facts without a name, an address or log text."""
    # aar_request(): anonymized facts — بيجهّز حقايق الحادثة من غير اسم ولا عنوان ولا نص لوج
    action = str(incident.get("containment_action") or "").lower()
    what = next((name for word, name in (("disable", "one account was disabled"), ("isolate", "the host was isolated"), ("block", "one address was blocked")) if word in action), "a containment step is recorded" if action else "no containment is recorded")
    how = " by the automatic policy" if "automatic" in action else " after a person approved it" if incident.get("approval_id") else ""
    facts = [f"MITRE ATT&CK technique {incident['mitre_technique_id']} was detected", f"The asset has criticality tier {tier}", f"Containment: {what}{how}",
             "The service was restored afterwards" if incident.get("recovered_at") else "No recovery time is recorded"]
    names = dict(MTTD="Time to detect", MTTC="Time to contain", MTTR="Time to recover")
    for l in levels:
        facts.append(f"{names[l['metric']]}: " + (f"{l['value']:g} seconds, target {l['target']} seconds, {l['state'].lower()}" if l["value"] is not None else f"not recorded, target {l['target']} seconds"))
    return dict(facts=[dict(id=f"F{i}", text=t) for i, t in enumerate(facts, 1)], controls=[dict(id=c["id"], name=c["name"]) for c in controls])


def aar_check(answer, request):
    # aar_check(): validate review — بيتأكد من مراجعة الحادثة ويسيب المدعوم بالحقايق بس
    sources, controls = {f["id"]: f["text"] for f in request["facts"]}, {c["id"] for c in request["controls"]}
    summary, a = cited(answer["summary"], sources)
    causes, b = cited(answer["possible_causes"], sources)
    updates, c = cited([u for u in answer["updates"] if u["control"] in controls], sources)
    dropped = a + b + c + sum(u["control"] not in controls for u in answer["updates"])
    return (dict(summary=summary, possible_causes=causes, updates=updates, facts=sources) if summary else None), dropped


# ---- questions (RAG answer) ----------------------------------------------------------------------------------------------------------

def ask_request(question, clauses):
    # ask_request(): build question prompt — بيجهّز طلب السؤال للموديل بالبنود المسترجعة
    ids = {f"C{i}": c for i, c in enumerate(clauses, 1)}
    return dict(question=question, clauses=[dict(id=i, framework=kb.FRAMEWORKS.get(c["fw"], c["fw"]), text=c["title"] + ". " + c["text"]) for i, c in ids.items()]), ids


def ask_check(answer, request, ids):
    # ask_check(): validate answer — بيسيب بس الإجابة المستشهدة ببنود مفيدة
    useful = {r["clause"].strip("[] ") for r in answer["reading"] if r["helps"]}
    kept, dropped = cited([e for e in answer["answer"] if useful & {c.strip("[] ") for c in e["cites"]}], {c["id"]: c["framework"] + " " + c["text"] for c in request["clauses"]})
    return [dict(text=e["text"], cites=[dict(id=ids[c]["id"], citation=ids[c]["citation"], text=ids[c]["text"]) for c in e["cites"]]) for e in kept], dropped
