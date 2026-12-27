"""Risk methodologies, threat modelling, SLA audit, breach clock and AAR scoring (SRS M10-01/02, M12-02/03/04).

Pure functions, standard library only, no LLM. Every methodology below is a simplified project profile that follows the
structure of the named method. None of them is a claim of conformance, and every table and weight is visible to the user.
"""

import math
import re
from datetime import datetime, timedelta, timezone

import domain

# ---- selectable risk methodologies (M10-01) -------------------------------------------------------------------------

BAND = ("Low", "Medium", "High", "Critical")
VALUE4 = {1: 4, 2: 3, 3: 2, 4: 1}  # criticality tier -> value on a 1-4 scale


def reduced(likelihood, effectiveness):
    """Control effectiveness lowers likelihood. Rounded up, so a control never looks better than it is."""
    # reduced(): control effectiveness lowers likelihood — بيقلّل الاحتمالية حسب قوة الكنترول وبيقرّب لفوق
    left = 1 - min(effectiveness, domain.MAX_EFFECTIVENESS)
    return max(1, math.ceil(round(likelihood * left, 6)))


def _cut(score, limits):
    # _cut(): pick a band from thresholds — بيختار الباند حسب عدد الحدود اللي الدرجة عدّتها
    return BAND[sum(score > limit for limit in limits)]


def _nist(tier, likelihood, effectiveness, p):
    # _nist(): NIST 800-30 style likelihood x impact — بيحسب الدرجة بطريقة NIST قبل وبعد الكنترول
    impact = domain.impact_for(tier)
    def one(e):
        # one(): score for one effectiveness value — بيطلّع الدرجة والباند لقيمة كنترول واحدة
        score = round(likelihood * impact * (1 - min(e, domain.MAX_EFFECTIVENESS)), 2)
        return score, _cut(score, p["bands"]), f"{likelihood} x {impact} x (1 - {e})"
    return one(0), one(effectiveness)


def _iso27005(tier, likelihood, effectiveness, p):
    # _iso27005(): ISO 27005 style additive score — بيجمع قيمة الأصل والتهديد وسهولة الاستغلال
    value, threat = VALUE4[tier], (likelihood - 1) // 2
    def one(e):
        # one(): add asset value, threat and ease — بيجمع التلاتة ويطلّع الباند
        ease = 2 if e < 0.34 else 1 if e < 0.67 else 0
        return value + threat + ease, _cut(value + threat + ease, p["bands"]), f"asset value {value} + threat {threat} + ease of exploitation {ease}"
    return one(0), one(effectiveness)


def _octave(tier, likelihood, effectiveness, p):
    # _octave(): OCTAVE Allegro style relative risk — بيحسب الخطر النسبي وبيختار المجموعة المناسبة
    level = {1: 3, 2: 3, 3: 2, 4: 1}[tier]
    score = sum(rank * level for rank in p["ranking"].values())
    row = 2 if score >= 30 else 1 if score >= 16 else 0
    pools = (("4", "3", "3"), ("3", "2", "2"), ("2", "2", "1"))  # score row, probability column low..high
    def one(e):
        # one(): map probability column to a pool — بيحوّل الاحتمالية لعمود وبيجيب الدرجة
        l = reduced(likelihood, e)
        column = 2 if l >= 4 else 1 if l == 3 else 0
        pool = pools[row][column]
        return 5 - int(pool), BAND[4 - int(pool)], f"relative risk {score} of 45, probability {('low', 'medium', 'high')[column]}, pool {pool}"
    return one(0), one(effectiveness)


def _cramm(tier, likelihood, effectiveness, p):
    # _cramm(): CRAMM style asset x threat x vulnerability — بيحسب الدرجة على مقياس من واحد لسبعة
    value = {1: 10, 2: 7, 3: 4, 4: 2}[tier]
    def one(e):
        # one(): scale asset, threat and vulnerability — بيطلّع درجة متدرّجة لقيمة كنترول
        vulnerability = 3 if e < 0.34 else 2 if e < 0.67 else 1
        score = max(1, math.ceil(7 * value * likelihood * vulnerability / 150))
        return score, _cut(score, p["bands"]), f"ceil(7 x asset {value} x threat {likelihood} x vulnerability {vulnerability} / 150)"
    return one(0), one(effectiveness)


def _ebios(tier, likelihood, effectiveness, p):
    # _ebios(): EBIOS style severity x likelihood — بيضرب الخطورة في الاحتمالية
    severity = VALUE4[tier]
    def one(e):
        # one(): severity times reduced likelihood — بيحسب الناتج لقيمة كنترول واحدة
        v = max(1, reduced(likelihood, e) - 1)
        return severity * v, _cut(severity * v, p["bands"]), f"severity {severity} x likelihood {v}"
    return one(0), one(effectiveness)


def _mehari(tier, likelihood, effectiveness, p):
    # _mehari(): MEHARI style seriousness matrix — بيقرا الخطورة من مصفوفة أثر × احتمالية
    impact = VALUE4[tier]
    def one(e):
        # one(): read seriousness from the matrix — بيجيب الدرجة من خانة المصفوفة
        potential = max(1, reduced(likelihood, e) - 1)
        s = p["matrix"][impact - 1][potential - 1]
        return s, BAND[s - 1], f"seriousness matrix [impact {impact}][potentiality {potential}]"
    return one(0), one(effectiveness)


METHODS = {
    "NIST-800-30": dict(name="NIST SP 800-30 style", max=25, fn=_nist, params={"bands": [4, 9, 16]},
                        formula="likelihood (1-5) x impact (1-5) x (1 - control effectiveness)"),
    "ISO-27005": dict(name="ISO/IEC 27005 style matrix", max=8, fn=_iso27005, params={"bands": [2, 5, 7]},
                      formula="asset value (1-4) + threat likelihood (0-2) + ease of exploitation (0-2)"),
    "OCTAVE-ALLEGRO": dict(name="OCTAVE Allegro style", max=4, fn=_octave,
                           params={"ranking": {"reputation": 4, "financial": 3, "productivity": 5, "safety": 1, "fines": 2}},
                           formula="sum(impact area rank x impact value) with probability gives a mitigation pool 1-4, shown as 5 - pool"),
    "CRAMM": dict(name="CRAMM style", max=7, fn=_cramm, params={"bands": [2, 4, 6]},
                  formula="asset value (1-10) x threat (1-5) x vulnerability (1-3), scaled to 1-7"),
    "EBIOS": dict(name="EBIOS Risk Manager style", max=16, fn=_ebios, params={"bands": [3, 6, 9]},
                  formula="severity (1-4) x likelihood (1-4)"),
    "MEHARI": dict(name="MEHARI style", max=4, fn=_mehari,
                   params={"matrix": [[1, 1, 1, 2], [1, 2, 2, 3], [2, 2, 3, 4], [2, 3, 4, 4]]},
                   formula="seriousness (1-4) read from an impact by potentiality matrix"),
}


def check_params(method, params):
    """Analysts may tune weights, never the shape. Returns the full parameter set or raises ValueError."""
    # check_params(): validate tuned params against the method — بيتأكد إن الباراميترات اللي اتغيّرت شكلها صح
    if method not in METHODS:
        raise ValueError("Unknown methodology")
    out = dict(METHODS[method]["params"])
    for key, value in (params or {}).items():
        if key not in out:
            raise ValueError("Unknown parameter " + str(key))
        if key == "bands":
            if not (isinstance(value, list) and len(value) == 3 and all(type(v) in (int, float) for v in value)
                    and 0 < value[0] < value[1] < value[2] < METHODS[method]["max"]):
                raise ValueError("bands must be three rising numbers below the scale maximum")
        elif key == "ranking":
            if not (isinstance(value, dict) and set(value) == set(out[key]) and sorted(value.values(), key=str) == [1, 2, 3, 4, 5]):
                raise ValueError("ranking must give each impact area a different rank 1-5")
        elif key == "matrix":
            if not (isinstance(value, list) and len(value) == 4 and all(isinstance(r, list) and len(r) == 4 and all(v in (1, 2, 3, 4) for v in r)
                    and r == sorted(r) for r in value) and all(a <= b for low, high in zip(value, value[1:]) for a, b in zip(low, high))):
                raise ValueError("matrix must be 4 x 4, values 1-4, never falling")
        out[key] = value
    return out


def score(method, tier, likelihood, effectiveness, params=None):
    # score(): run one methodology and return a full result — بيشغّل الميثودولوجي ويرجّع النتيجة كاملة
    domain.inherent(likelihood, domain.impact_for(tier))  # shared input validation
    domain.residual(1, effectiveness)
    m, p = METHODS.get(method), check_params(method, params)
    (inherent, ib, iw), (residual, rb, rw) = m["fn"](tier, likelihood, effectiveness, p)
    return dict(method=method, name=m["name"], formula=m["formula"], max=m["max"], params=p,
                inputs=dict(tier=tier, likelihood=likelihood, effectiveness=effectiveness),
                inherent=inherent, inherent_band=ib, inherent_working=iw, residual=residual, residual_band=rb, residual_working=rw)


# ---- dependencies, single points of failure and STRIDE (M10-02) ----------------------------------------------------

NETWORK = ("gateway", "fortigate", "cisco")
STRIDE = {
    "Spoofing": "An identity can be forged or reused",
    "Tampering": "Data, code or configuration can be changed",
    "Repudiation": "An action cannot be proven afterwards",
    "Information Disclosure": "Data reaches someone who should not see it",
    "Denial of Service": "The service can be made unavailable",
    "Elevation of Privilege": "More rights than intended can be gained",
}
BY_ROLE = {  # element type decides which categories apply, in the spirit of STRIDE per element
    "web": ("Spoofing", "Tampering", "Information Disclosure", "Denial of Service", "Elevation of Privilege"),
    "api": ("Spoofing", "Tampering", "Information Disclosure", "Denial of Service", "Elevation of Privilege"),
    "chatbot": ("Tampering", "Information Disclosure", "Repudiation", "Denial of Service"),
    "dc": ("Spoofing", "Elevation of Privilege", "Denial of Service", "Information Disclosure"),
    "linux": ("Tampering", "Elevation of Privilege", "Repudiation"),
    "client": ("Spoofing", "Tampering", "Elevation of Privilege"),
    "siem": ("Repudiation", "Tampering", "Denial of Service"),
    "grc": ("Tampering", "Repudiation", "Information Disclosure"),
    "management": ("Elevation of Privilege", "Spoofing"),
    "gateway": ("Denial of Service", "Tampering"), "fortigate": ("Denial of Service", "Tampering"), "cisco": ("Denial of Service", "Tampering"),
}
WHY = {
    "web": "public entry point that handles user input", "api": "accepts requests from other services", "chatbot": "sends untrusted text to a model",
    "dc": "holds every identity", "linux": "multi-user host with privileged accounts", "client": "used by people, runs downloaded content",
    "siem": "holds the evidence", "grc": "holds decisions and approvals", "management": "controls other systems",
    "gateway": "all traffic crosses it", "fortigate": "all traffic crosses it", "cisco": "all traffic crosses it",
}


def graph(assets):
    """Edges from published dependencies plus one stated assumption: every host needs the gateway to be reachable."""
    # graph(): build dependency edges between assets — بيبني خطوط الاعتمادية بين الأصول
    by_role = {}
    for key, a in assets.items():
        by_role.setdefault(a["role"], []).append(key)
    edges = []
    for key, a in assets.items():
        for need in a.get("depends_on", []):
            edges += [dict(source=key, target=t, kind="declared") for t in by_role.get(need, [])]
        if a["role"] not in NETWORK:
            edges += [dict(source=key, target=t, kind="network path (assumption)") for t in by_role.get("gateway", [])]
    return edges


def cycles(edges):
    """Nodes that take part in a dependency cycle. Policy: cycles are reported, never silently accepted."""
    # cycles(): find nodes inside a dependency cycle — بيلاقي العقد اللي واقعة في دورة اعتمادية
    out = {}
    for e in edges:
        out.setdefault(e["source"], set()).add(e["target"])
    def reach(start):
        # reach(): nodes reachable from a start node — بيجمع كل العقد اللي ممكن توصلها من البداية
        seen, stack = set(), list(out.get(start, ()))
        while stack:
            n = stack.pop()
            if n not in seen:
                seen.add(n)
                stack.extend(out.get(n, ()))
        return seen
    return sorted(n for n in out if n in reach(n))


def single_points(assets, edges):
    """An asset is a SPOF when others need it, directly or not, and no second asset offers the same role."""
    # single_points(): find single points of failure — بيلاقي الأصول اللي لو وقعت توقّف غيرها
    needed = {}
    for e in edges:
        needed.setdefault(e["target"], set()).add(e["source"])
    roles = [a["role"] for a in assets.values()]
    out = []
    for key, a in assets.items():
        seen, stack = set(), list(needed.get(key, ()))
        while stack:
            n = stack.pop()
            if n not in seen and n != key:
                seen.add(n)
                stack.extend(needed.get(n, ()))
        if seen and roles.count(a["role"]) == 1:
            out.append(dict(asset=key, host=a["hostname"], role=a["role"], dependents=len(seen),
                            affected=sorted(assets[n]["hostname"] for n in seen),
                            tightest_mtd=min(assets[n]["mtd_minutes"] for n in seen),
                            reason=f"Only one {a['role']} exists and {len(seen)} assets stop working without it"))
    return sorted(out, key=lambda s: (-s["dependents"], s["host"]))


def threats(assets, findings=()):
    """STRIDE proposals. A category claimed by a verified Red finding is marked as evidenced, the rest are hypotheses."""
    # threats(): propose STRIDE threats per asset — بيقترح تهديدات STRIDE لكل أصل حسب دوره
    seen = {}
    for f in findings:
        if f.get("exploit_status") == "verified":
            seen.setdefault((f["target_asset"], str(f.get("stride_category", "")).strip().casefold()), []).append(f["finding_id"])
    out = []
    for key, a in assets.items():
        claimed = {c for (asset, c) in seen if asset == key}
        for category in STRIDE:
            evidence = seen.get((key, category.casefold()), [])
            if category not in BY_ROLE.get(a["role"], ()) and category.casefold() not in claimed:
                continue
            out.append(dict(id=f"{key[:8]}:{category}", asset=key, host=a["hostname"], category=category,
                            reason=f"{STRIDE[category]}. This asset {WHY.get(a['role'], 'has no role profile')}.",
                            basis="verified Red finding" if evidence else "role profile, not observed", evidence=evidence))
    return out


# ---- supplier SLA audit (M12-02) --------------------------------------------------------------------------------------

VAGUE = {
    r"commercially reasonable|reasonable (?:efforts?|endeavou?rs)": "No measurable duty. Any effort can be called reasonable",
    r"best[- ]efforts?|best endeavou?rs": "Effort is promised, not a result",
    r"as soon as (?:possible|practicable)|promptly|without delay|in a timely (?:manner|fashion)": "No time limit that can be missed",
    r"where (?:possible|practicable|feasible)|if feasible": "The supplier decides when the duty applies",
    r"from time to time|periodically|regularly": "No stated frequency",
    r"industry[- ]standard|adequate|appropriate (?:measures|security)|state of the art": "No named standard to check against",
    r"(?:at|in) (?:its|the (?:supplier|provider|vendor)'?s?) (?:sole |absolute )?discretion": "The supplier alone decides",
    r"aims? to|strives? to|endeavou?rs? to|targets? (?:an?|to)|intends? to": "An aim is not an obligation",
    r"approximately|around \d|about \d": "The number is not binding",
}
WEAK = {
    r"sole (?:and exclusive )?remedy": "Limits you to the credit, even after a serious failure",
    r"(?:may|can) (?:change|amend|modify) (?:this|the|these) (?:agreement|sla|terms|service levels?)": "The supplier can change the promise on its own",
    r"(?:not|in no event)[^.]{0,40}liable": "Liability is excluded. Check what remains",
    r"scheduled maintenance[^.]{0,60}(?:excluded|does not count|not included)": "Maintenance is excluded. Check that its length is capped",
}
MUST = {
    "Availability percentage": r"\d{2,3}(?:\.\d+)?\s*%",
    "Measurement window": r"(?:per|each|every|calendar|monthly|quarterly|annual(?:ly)?)\s*(?:month|quarter|year)?",
    "Penalty or service credit": r"service credit|penalt|liquidated damages|refund",
    "Recovery time (RTO)": r"recovery time|\brto\b|restor\w+ (?:the )?service[^.]{0,30}within",
    "Data loss limit (RPO)": r"recovery point|\brpo\b|data loss",
    "Breach notification deadline": r"(?:breach|incident)[^.]{0,120}within \w+ ?(?:\(\d+\) ?)?(?:hours?|days?)|within \w+ ?(?:\(\d+\) ?)?(?:hours?|days?)[^.]{0,120}(?:breach|incident)",
    "Right to audit": r"right to audit|audit rights?|may audit|audit report",
    "Exit and data return": r"terminat\w+[^.]{0,200}(?:return|delet|transfer)|(?:return|delet|transfer)[^.]{0,200}terminat\w+|exit (?:plan|assistance)",
}


def sentences(pages):
    # sentences(): split pages into numbered sentences — بيقطّع الصفحات لجمل مرقّمة
    for number, page in enumerate(pages, 1):
        for s in re.split(r"(?<=[.;!?])\s+(?=[A-Z0-9(])|\n{2,}", page):
            s = " ".join(s.split())
            if len(s) > 3:
                yield number, s


def _duration(text, words):
    # _duration(): read a duration near keywords as minutes — بيطلّع المدة جنب الكلمات ويحوّلها دقايق
    m = re.search(r"(?:" + words + r")[^.]{0,60}?(\d+(?:\.\d+)?)\s*(minute|hour|day)", text, re.I)
    return float(m.group(1)) * {"minute": 1, "hour": 60, "day": 1440}[m.group(2).lower()] if m else None


def audit_sla(pages, asset=None):
    """Flags for a human reviewer. Quotes the text and never says a clause is legally void."""
    # audit_sla(): flag weak and missing SLA clauses — بيحدد البنود الضعيفة والناقصة في اتفاقية الخدمة
    flags, whole = [], "\n".join(pages)
    if not whole.strip():
        raise ValueError("The document has no text")
    for number, s in sentences(pages):
        for table, kind in ((VAGUE, "Vague"), (WEAK, "Weak position")):
            for pattern, why in table.items():
                m = re.search(pattern, s, re.I)
                if m:
                    flags.append(dict(kind=kind, term=m.group(0), page=number, quote=s[:300], reason=why))
    missing = [name for name, pattern in MUST.items() if not re.search(pattern, whole, re.I | re.S)]
    flags += [dict(kind="Missing", term=name, page=None, quote="", reason="No clause found. Ask the supplier to state it") for name in missing]
    numbers, rates = [], [float(x) for x in re.findall(r"(\d{2,3}(?:\.\d+)?)\s*%", whole) if 90 <= float(x) <= 100]
    if rates:
        rate = min(rates)
        down = round((100 - rate) / 100 * 30 * 1440, 1)
        numbers.append(dict(name="Allowed downtime in a 30 day month", value=down, unit="min", source=f"{rate}% availability"))
        if asset and down > asset["mtd_minutes"]:
            flags.append(dict(kind="Conflict with BIA", term=f"{rate}%", page=None, quote="", reason=f"{down} min of downtime can pass without a breach of the SLA. The asset tolerates {asset['mtd_minutes']} min (MTD)"))
    for name, words, limit in (("RTO", r"recovery time|\brto\b|restor\w+ (?:the )?service", "mtd_minutes"), ("RPO", r"recovery point|\brpo\b|data loss", "rpo_minutes")):
        value = _duration(whole, words)
        if value is None:
            continue
        numbers.append(dict(name="Supplier " + name, value=value, unit="min", source="stated in the text"))
        room = asset[limit] - (domain.DEFAULT_WRT_MIN if name == "RTO" else 0) if asset else None
        if asset and value > room:
            flags.append(dict(kind="Conflict with BIA", term=name, page=None, quote="",
                              reason=f"Supplier {name} {value:g} min is above the {room} min this asset can accept" + (f" (MTD {asset[limit]} less {domain.DEFAULT_WRT_MIN} min WRT)" if name == "RTO" else "")))
    return dict(flags=flags, numbers=numbers, counts={k: sum(f["kind"] == k for f in flags) for k in ("Vague", "Weak position", "Missing", "Conflict with BIA")},
                note="Review items for a person. This is not legal advice and does not decide whether a clause is enforceable.")


def recommend_site(asset, strategies, budget):
    """Cheapest strategy that satisfies both BIA rules inside the budget, with the reason when none does."""
    # recommend_site(): pick the cheapest recovery site that fits — بيختار أرخص موقع تعافي يعدّي شروط الـ BIA والميزانية
    table, cheapest = domain.recovery_options(asset["mtd_minutes"], asset["rpo_minutes"], strategies)
    fits = [r for r in table if r["meets"] and r["cost"] <= budget]
    if fits:
        best = min(fits, key=lambda r: (r["cost"], r["id"]))
        return dict(pick=best["id"], cost=best["cost"], reason="Cheapest option that passes RTO + WRT <= MTD and RPO within the budget")
    if cheapest:
        need = next(r["cost"] for r in table if r["id"] == cheapest)
        return dict(pick=None, cost=None, reason=f"Budget is {need - budget:g} short of {cheapest}, the cheapest option that passes")
    return dict(pick=None, cost=None, reason="No option meets this MTD and RPO. The requirement or the catalog must change")


# ---- breach notification clock (M12-03) ------------------------------------------------------------------------------

CSIRT = [
    dict(role="Incident commander", holder="SOC lead", duty="Runs the response, owns the timeline", level=1),
    dict(role="Technical lead", holder="Blue team analyst", duty="Contains, preserves evidence, reports facts", level=1),
    dict(role="Data protection officer", holder="Data protection officer", duty="Decides if personal data is affected, drafts the notice", level=2),
    dict(role="Legal and compliance", holder="Legal counsel", duty="Confirms jurisdiction, wording and deadline", level=2),
    dict(role="CISO", holder="CISO", duty="Approves the notice and accepts residual risk", level=2),
    dict(role="Communications", holder="Communications officer", duty="Speaks to customers and press after approval", level=3),
    dict(role="Executive sponsor", holder="CEO office", duty="Decides on service shutdown and external help", level=3),
]
DUTIES = [
    dict(id="GDPR-33", regime="GDPR", to="Supervisory authority", hours=72, citation="GDPR (EU 2016/679), Art. 33(1)", verified=True),
    dict(id="PDPL-CENTER", regime="PDPL", to="Personal Data Protection Center", hours=72, citation="Egypt PDPL (Law No. 151 of 2020), breach notification", verified=False),
    dict(id="PDPL-SUBJECT", regime="PDPL", to="Affected data subjects", working_days=3, after="PDPL-CENTER",
         citation="Egypt PDPL (Law No. 151 of 2020), notice to data subjects", verified=False),
]


def parse_utc(value):
    # parse_utc(): parse an ISO time into UTC — بيشترط تحديد المنطقة الزمنية وبيحوّل الوقت للتوقيت العالمي
    moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if not moment.tzinfo:
        raise ValueError("A time zone is required")
    return moment.astimezone(timezone.utc)


def add_working_days(start, days):
    """Egyptian working week, Friday and Saturday off. Public holidays are not known here and only make the date earlier."""
    # add_working_days(): add Egyptian working days — بيزوّد أيام شغل بالأسبوع المصري من غير الجمعة والسبت
    moment = start
    while days:
        moment += timedelta(days=1)
        days -= moment.weekday() not in (4, 5)
    return moment


def breach_clock(aware_at, regimes, sent, now):
    """Live state of every duty. `sent` maps duty id to the recorded time of the notice."""
    # breach_clock(): live state of each notification duty — بيحسب حالة كل واجب إخطار ووقته المتبقّي
    aware, now, out = parse_utc(aware_at), parse_utc(now), []
    for d in DUTIES:
        if d["regime"] not in regimes:
            continue
        done = parse_utc(sent[d["id"]]) if sent.get(d["id"]) else None
        if "hours" in d:
            due = aware + timedelta(hours=d["hours"])
        elif sent.get(d["after"]):
            due = add_working_days(parse_utc(sent[d["after"]]), d["working_days"])
        else:
            due = None
        left = None if due is None else round((due - (done or now)).total_seconds())
        state = ("Waiting for the first notice" if due is None else "Sent on time" if done and left >= 0 else "Sent late" if done
                 else "Overdue" if left < 0 else "Urgent" if left < 24 * 3600 else "Running")
        out.append(dict(id=d["id"], regime=d["regime"], to=d["to"], due=due.isoformat() if due else None, seconds_left=None if done else left, state=state,
                        sent_at=done.isoformat() if done else None, citation=d["citation"],
                        citation_status="public text" if d["verified"] else "deadline not yet verified against the Official Gazette"))
    return out


def escalation(tier, clock):
    """Level 1 technical, 2 management, 3 executive. Rises with asset criticality and with the clock."""
    # escalation(): choose the CSIRT escalation level — بيحدّد مستوى التصعيد حسب أهمية الأصل والساعة
    states = {c["state"] for c in clock}
    if "Overdue" in states or tier == 1:
        return 3
    return 2 if clock or tier == 2 else 1


def breach_draft(case, incident, asset, clock):
    # breach_draft(): build the unsent breach notice draft — بيجهّز مسودة إخطار الخرق من غير ما يبعتها
    lines = [f"DRAFT - NOT SENT. Personal data breach notice for: {', '.join(c['to'] for c in clock)}",
             f"Affected system: {asset['hostname']} (criticality tier {asset['criticality_tier']})",
             f"We became aware at: {case['aware_at']}",
             f"Detected at: {incident.get('detected_at') or 'not recorded'}",
             f"Contained at: {incident.get('contained_at') or 'not yet contained'}",
             f"Measure taken: {incident.get('containment_action') or 'not recorded'}",
             f"Personal data involved: {case['data_note']}",
             "Number of people affected: TO BE COMPLETED BY THE DATA PROTECTION OFFICER",
             "Likely consequences: TO BE COMPLETED BY THE DATA PROTECTION OFFICER",
             "Contact point: TO BE COMPLETED", "",
             "Source: Blue incident " + incident["incident_id"] + f" revision {incident['revision']}",
             "Legal basis: " + "; ".join(f"{c['citation']} ({c['citation_status']})" for c in clock)]
    return "\n".join(lines)


# ---- after-action review scoring (M12-04) -----------------------------------------------------------------------------

TARGETS = {  # synthetic internal service levels per criticality tier, seconds
    1: dict(mttd_sec=300, mttc_sec=900, mttr_sec=3600), 2: dict(mttd_sec=600, mttc_sec=1800, mttr_sec=7200),
    3: dict(mttd_sec=900, mttc_sec=3600, mttr_sec=14400), 4: dict(mttd_sec=1800, mttc_sec=7200, mttr_sec=28800),
}
CONTROL_FOR = {"T1110": "C-MFA", "T1078": "C-MFA", "T1558": "C-MFA", "T1548": "C-VULN", "T1068": "C-VULN", "T1190": "C-VULN",
               "T1053": "C-MON", "T1071": "C-NET", "T1557": "C-NET", "T1021": "C-NET"}
LATE = {"mttd_sec": ("C-MON", "Detection was slower than the target. Review rule coverage and log sources for this asset."),
        "mttc_sec": ("C-IR", "Containment was slower than the target. Review approval waiting time and the containment step in the SOP."),
        "mttr_sec": ("C-BKP", "Recovery was slower than the target. Test the restore procedure and compare it with the BIA.")}


def score_aar(incident, tier, finding=None):
    # score_aar(): grade response metrics and advise controls — بيقيّم زمن الاستجابة ويقترح كنترولات
    levels, advice = [], []
    for key, target in TARGETS[tier].items():
        value = incident.get(key)
        state = "Unresolved" if value is None else "Met" if value <= target else "Missed"
        levels.append(dict(metric=key.split("_")[0].upper(), value=value, target=target, state=state))
        if state == "Missed":
            advice.append(dict(control=LATE[key][0], text=LATE[key][1], because=f"{key.split('_')[0].upper()} {value:g} s against {target} s"))
    technique = str(incident.get("mitre_technique_id") or "")
    control = CONTROL_FOR.get(technique.split(".")[0])
    if control:
        advice.append(dict(control=control, text="Review this control and regenerate its SOP. The technique was used against an asset it should protect.", because=technique))
    if finding and len(finding.get("chain_steps") or []) > 1:
        advice.append(dict(control="C-PEN", text="Retest the whole chain after the fix, not only its last step.", because=f"Red finding with {len(finding['chain_steps'])} steps"))
    if not incident.get("contained_at"):
        advice.append(dict(control="C-IR", text="No containment was recorded. Decide whether the incident is still open.", because="contained_at is empty"))
    return dict(levels=levels, recommendations=advice, targets="Synthetic service levels per tier, set by the project")


def timeline(asset, findings, incidents, history, treatments):
    """One ordered trace for an asset (E07-01). Each step states where it came from."""
    # timeline(): merge all sources into one ordered trace — بيجمّع كل المصادر في خط زمني مرتّب للأصل
    rows = []
    def add(at, step, text, origin, ref):
        # add(): append one timeline row if it has a time — بيضيف سطر للخط الزمني لو ليه وقت
        if at:
            rows.append(dict(at=parse_utc(at).isoformat(), step=step, text=text, origin=origin, ref=ref))
    for f in findings:
        chain = " then ".join(str(s.get("evidence", ""))[:60] for s in f["payload"]["chain_steps"])
        add(f["received_at"], "Red finding", f"{f['payload']['cwe_id']} {f['payload']['mitre_technique_id']}, {len(f['payload']['chain_steps'])} step chain: {chain}", "verified by Red", f["event_id"])
    for i in incidents:
        p, ref = i["payload"], i["event_id"]
        add(p["started_at"], "Activity started", p["mitre_technique_id"], "observed by Blue", ref)
        add(p["detected_at"], "Blue alert", p["xai"]["reason"], "Blue explanation", ref)
        add(p["contained_at"], "Containment", p["containment_action"], "human approved" if p.get("approval_id") else "reported by Blue, no approval reference", ref)
        add(p["recovered_at"], "Recovery", p["residual_status"], "observed by Blue", ref)
        add(i["received_at"], "GRC receipt", f"Incident revision {i['revision']}, after-action draft available", "GRC", ref)
    for h in history:
        before = "none" if h["residual_before"] is None else round(h["residual_before"], 2)
        add(h["at"], "Risk update", f"Residual {before} to {round(h['residual_after'], 2)}", "deterministic calculation", h["risk_id"])
    for t in treatments:
        add(t["created_at"], "Treatment requested", f"{t['strategy']}: {t['rationale'][:120]}", "requested by " + t["requested_by"], t["risk_id"])
        add(t["decided_at"], "Treatment decision", t["status"], "decided by " + str(t["decided_by"]), t["risk_id"])
    return sorted(rows, key=lambda r: r["at"])
