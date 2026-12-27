"""Deterministic GRC domain rules. Pure functions, standard library only, no LLM in any numeric decision.

Methodology PROJECT-NIST800-30-LITE v1 is project-defined (ADR-006): it borrows the likelihood x impact
structure of NIST SP 800-30 / ISO 27005 but is not a claim of conformance. Currency is a synthetic unit (ADR-010).
"""

from itertools import combinations

METHOD_ID = "PROJECT-NIST800-30-LITE"
FORMULA_VERSION = "1"
SCALE = (1, 5)
IMPACT_BY_TIER = {1: 5, 2: 4, 3: 3, 4: 2}
BANDS = ((4, "Low"), (9, "Medium"), (16, "High"), (25, "Critical"))
MAX_EFFECTIVENESS = 0.9
BASELINE_LIKELIHOOD = 2
DEFAULT_WRT_MIN = 30  # assumption: work recovery time per asset until the BIA owner supplies a value
UNITS = {"minutes": 1, "hours": 60, "days": 1440}


def to_minutes(value, unit="minutes"):
    # to_minutes(): convert a value in a unit to minutes — بيحوّل القيمة من وحدتها لدقايق بعد ما يتأكد منها
    if unit not in UNITS:
        raise ValueError("Unknown unit")
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
        raise ValueError("Value must be a non-negative number")
    return value * UNITS[unit]


def validate_bia(mtd, rto, wrt, rpo, rpo_limit):
    """RTO + WRT <= MTD and, independently, RPO <= approved data-loss tolerance (all minutes)."""
    # validate_bia(): check the two BIA invariants — بيتأكد من معادلة الزمن ومن حدود الـ RPO كل واحدة لوحدها
    for v in (mtd, rto, wrt, rpo, rpo_limit):
        if isinstance(v, bool) or not isinstance(v, (int, float)) or v < 0:
            raise ValueError("BIA values must be non-negative numbers")
    return dict(
        timeline_ok=rto + wrt <= mtd,
        timeline=f"{rto} + {wrt} = {rto + wrt} vs MTD {mtd}",
        rpo_ok=rpo <= rpo_limit,
        rpo=f"RPO {rpo} vs tolerance {rpo_limit}",
    )


def band(score):
    # band(): map a score to its risk band — بيحوّل الدرجة للباند بتاعها
    for limit, name in BANDS:
        if score <= limit:
            return name
    raise ValueError("Score out of range")


def impact_for(tier):
    # impact_for(): impact value for a criticality tier — بيرجّع قيمة الأثر حسب درجة أهمية الأصل
    if tier not in IMPACT_BY_TIER:
        raise ValueError("Unknown criticality tier")
    return IMPACT_BY_TIER[tier]


def inherent(likelihood, impact):
    # inherent(): likelihood times impact after validation — بيضرب الاحتمالية في الأثر بعد التأكد من المدخلات
    for v in (likelihood, impact):
        if isinstance(v, bool) or not isinstance(v, int) or not SCALE[0] <= v <= SCALE[1]:
            raise ValueError("Scale values must be integers 1-5")
    return likelihood * impact


def residual(inherent_score, effectiveness):
    # residual(): inherent score lowered by control effectiveness — بيقلّل الدرجة الأصلية حسب فاعلية الكنترول
    if isinstance(effectiveness, bool) or not isinstance(effectiveness, (int, float)) or not 0 <= effectiveness <= 1:
        raise ValueError("Effectiveness must be within 0-1")
    return round(inherent_score * (1 - min(effectiveness, MAX_EFFECTIVENESS)), 2)


def assess(tier, likelihood, effectiveness):
    """Everything needed to reproduce a score: inputs, methodology and version travel with the result."""
    # assess(): full reproducible score with its inputs — بيطلّع النتيجة كاملة مع مدخلاتها والميثودولوجي عشان تتعاد
    impact = impact_for(tier)
    inh = inherent(likelihood, impact)
    res = residual(inh, effectiveness)
    return dict(
        methodology_id=METHOD_ID, formula_version=FORMULA_VERSION,
        inputs=dict(tier=tier, impact=impact, likelihood=likelihood, effectiveness=effectiveness),
        inherent=inh, inherent_band=band(inh), residual=res, residual_band=band(max(1, round(res))),
    )


def policy_inputs(baseline_effectiveness, findings, incidents):
    """Project-defined update policy v1 (Red/Blue ingestion, GRC-0607/0608).

    Verified Red finding -> likelihood >= 4, >= 5 for a chain of two or more steps.
    Blue incident on the asset -> likelihood >= 4 (the event occurred); a recorded containment adds 0.15
    to control effectiveness once (the response capability is demonstrated), capped at 0.9. More incidents
    never make controls look stronger. Unverified claims change nothing.
    """
    # policy_inputs(): derive likelihood and effectiveness from receipts — بيحدّد الاحتمالية والفاعلية من فايندنجز وحوادث متحقّقة
    likelihood, effectiveness, causes = BASELINE_LIKELIHOOD, baseline_effectiveness, []
    for f in findings:
        if f.get("exploit_status") != "verified":
            continue
        target = 5 if len(f.get("chain_steps") or []) >= 2 else 4
        if target > likelihood:
            likelihood = target
        causes.append(f"Red finding {f['finding_id'][:8]}")
    for i in incidents:
        likelihood = max(likelihood, 4)
        causes.append(f"Blue incident {i['incident_id'][:8]} r{i['revision']}")
    if any(i.get("contained_at") for i in incidents):
        effectiveness = min(MAX_EFFECTIVENESS, effectiveness + 0.15)
    return likelihood, round(effectiveness, 2), causes


def optimize(risks, safeguards, budget):
    """Exact budget-constrained optimizer by exhaustive enumeration (catalog must stay <= 16 items).

    risks: [{id, role, tier, likelihood, effectiveness}]
    safeguards: [{id, cost, effectiveness, roles ('*' or list), requires: [ids], excludes: [ids]}]
    Objective: maximise total residual-risk reduction. Ties: lower cost, then lexicographic ids.
    """
    # optimize(): exact budget-constrained safeguard selection — بيختار أحسن توليفة ضوابط في حدود الميزانية بالتعداد الكامل
    if budget < 0:
        raise ValueError("Budget must be non-negative")
    if len(safeguards) > 16:
        raise ValueError("Catalog too large for exact enumeration")
    by_id = {s["id"]: s for s in safeguards}
    base = sum(assess(r["tier"], r["likelihood"], r["effectiveness"])["residual"] for r in risks)

    def total(chosen):
        # total(): total residual risk for a chosen set — بيحسب إجمالي الخطر المتبقّي لتوليفة ضوابط
        out = 0.0
        for r in risks:
            keep = 1 - r["effectiveness"]
            for sid in chosen:
                s = by_id[sid]
                if s["roles"] == "*" or r["role"] in s["roles"]:
                    keep *= 1 - s["effectiveness"]
            eff = min(MAX_EFFECTIVENESS, 1 - keep)
            out += assess(r["tier"], r["likelihood"], eff)["residual"]
        return out

    def feasible(chosen):
        # feasible(): check budget, requires and excludes — بيتأكد إن التوليفة في الميزانية وشروط الاعتمادية متظبطة
        picked = set(chosen)
        if sum(by_id[i]["cost"] for i in chosen) > budget:
            return False
        for i in chosen:
            if any(req not in picked for req in by_id[i].get("requires", [])):
                return False
            if any(ex in picked for ex in by_id[i].get("excludes", [])):
                return False
        return True

    ids = sorted(by_id)
    best, best_key, examined = (), None, 0
    for n in range(len(ids) + 1):
        for chosen in combinations(ids, n):
            examined += 1
            if not feasible(chosen):
                continue
            gain = round(base - total(chosen), 2)
            key = (-gain, sum(by_id[i]["cost"] for i in chosen), chosen)
            if best_key is None or key < best_key:
                best, best_key = chosen, key
    cost = sum(by_id[i]["cost"] for i in best)
    return dict(
        status="optimal", method="exhaustive enumeration", examined=examined, budget=budget,
        chosen=list(best), cost=cost, residual_before=round(base, 2),
        residual_after=round(base + best_key[0], 2), reduction=round(-best_key[0], 2),
        note="Recommendation only. Never applied without human approval.",
    )


def recovery_options(mtd, rpo_limit, strategies, wrt=DEFAULT_WRT_MIN):
    # recovery_options(): test each strategy against the BIA — بيختبر كل استراتيجية تعافي ويطلّع الأرخص اللي تنفع
    rows = []
    for s in strategies:
        check = validate_bia(mtd, s["rto"], wrt, s["rpo"], rpo_limit)
        rows.append(dict(s, **check, meets=check["timeline_ok"] and check["rpo_ok"]))
    ok = [r for r in rows if r["meets"]]
    return rows, (min(ok, key=lambda r: (r["cost"], r["id"]))["id"] if ok else None)


def aar_draft(incident, finding=None):
    """Facts only, copied from the Blue record. Lessons and policy changes are left for the reviewer."""
    # aar_draft(): facts-only AAR draft from a Blue record — بيجهّز مسودة مراجعة بالحقائق بس من سجل بلو
    steps = [("Started", incident.get("started_at")), ("Detected", incident.get("detected_at")),
             ("Contained", incident.get("contained_at")), ("Recovered", incident.get("recovered_at"))]
    return dict(
        status="DRAFT for human review",
        incident_id=incident["incident_id"], revision=incident["revision"],
        asset=incident["target_asset"], technique=incident["mitre_technique_id"],
        exercise_run_id=incident["exercise_run_id"],
        timeline=[dict(step=n, at=t) for n, t in steps],
        metrics=dict(mttd_sec=incident.get("mttd_sec"), mttc_sec=incident.get("mttc_sec"), mttr_sec=incident.get("mttr_sec")),
        containment_action=incident.get("containment_action"), residual_status=incident.get("residual_status"),
        linked_finding=incident.get("finding_id"), finding_verified=bool(finding and finding.get("exploit_status") == "verified"),
        open_items=["Root cause and lessons learned", "Policy or procedure updates", "Owner sign-off"],
    )
