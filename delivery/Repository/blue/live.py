"""Source-specific online scoring and idempotent incident creation."""

from collections import defaultdict
from math import exp
from statistics import median
from uuid import NAMESPACE_URL, uuid5

from sklearn.neighbors import NearestNeighbors

from .events import instant
from .store import now

NAMES = (
    "events",
    "failures",
    "denials",
    "distinct codes",
    "process starts",
    "persistence observations",
    "DNS entropy",
    "sessions",
)
# Minimum change units prevent tiny variations dominating a sparse baseline.
FLOORS = (25, 2, 5, 6, 12, 5, 2, 10)
CUTOFF = 0.80


def minute(r):
    # minute(): floor a timestamp to the minute — بياخد وقت الحدث وينزّله لأقرب دقيقة
    return instant(r["timestamp_utc"]).replace(second=0, microsecond=0).isoformat()


def vector(rows):
    # vector(): count features for one minute — بيحسب أرقام الدقيقة: فشل ورفض وعمليات وإنتروبي
    kinds = [r["kind"] for r in rows]
    return [
        len(rows),
        kinds.count("failure"),
        kinds.count("denied"),
        len({r["code"] for r in rows}),
        kinds.count("process"),
        # On Linux the same thing is a watched change to cron, systemd or sudoers.
        sum(
            r["kind"] in ("registry", "wmi")
            or r.get("audit_key") in ("cron", "systemd", "sudoers")
            for r in rows
        ),
        max(r["dns_entropy"] for r in rows),
        kinds.count("session"),
    ]


def assess(source, rows, history):
    # assess(): score a window via KNN and rules — بيقيّم الدقيقة بالجيران الأقرب وقواعد ثابتة ويطلّع احتمال خطر
    x = vector(rows)
    prior = history[-120:]
    reference = [0] * len(x)
    # A sparse source starts with explicit signal thresholds only.
    distance = 0
    if len(prior) >= 12:
        scale = [max(f, median(col) * 0.5) for f, col in zip(FLOORS, zip(*prior))]

        def norm(row):
            # norm(): scale a row by the baseline — بيقسّم القيم على المقياس عشان تبقى على نفس النسبة
            return [n / s for n, s in zip(row, scale)]

        nn = NearestNeighbors(n_neighbors=3, algorithm="kd_tree").fit(
            [norm(r) for r in prior]
        )
        distances, indices = nn.kneighbors([norm(x)])
        reference = prior[indices[0][0]]
        distance = float(distances[0].mean())
        # Partial / quiet minutes are not anomalous on volume alone.
        if not any(n > ref for n, ref in zip(x, reference)):
            distance = 0
    else:
        scale = FLOORS
    contributions = [
        (max(0, n - ref) / s, i)
        for i, (n, ref, s) in enumerate(zip(x, reference, scale))
    ]
    strength, idx = max(contributions)
    novelty = 1 - exp(-min(strength, distance) / 2)
    threat = any(
        source == "Windows Defender" and r["code"] in (1116, 1118, 1119) for r in rows
    )
    failed_then_session = False
    failures = 0
    for r in rows:
        if r["kind"] == "failure":
            failures += 1
        if r["kind"] == "session" and failures >= 3:
            failed_then_session = True
    signals = [
        (
            0.98 if threat else 0,
            "Defender reported a detection or remediation error",
            "Check the Defender event and its remediation status.",
        ),
        (
            0.94 if failed_then_session else 0,
            "A session followed repeated failures on this feed",
            "Verify whether these events concern the same account.",
        ),
        (
            min(0.96, x[1] / 6),
            "Authentication failures accumulated",
            "Compare the failure count with authorized login activity.",
        ),
        (
            min(0.95, x[2] / 12),
            "Repeated traffic denials",
            "Check the firewall policy and destination in the original logs.",
        ),
        (
            min(0.91, max(0, x[6] - 3) / 2),
            "High DNS name entropy",
            "Review the original DNS context for expected automated services.",
        ),
        (
            min(0.90, x[5] / 20),
            "Concentrated persistence changes",
            "Check for expected software or configuration changes.",
        ),
        (
            novelty,
            "Unusual behavior relative to this feed",
            "Compare the time window with planned maintenance.",
        ),
    ]
    score, title, advice = max(signals, key=lambda s: s[0])
    score = round(score, 4)
    if score == 0:
        title = "No strong signal in this window"
    basis = f"{len(prior)} earlier non-alerting minutes"
    if len(prior) >= 12:
        explanation = f"The nearest-neighbor score was {novelty:.2f} against {basis}. Largest increase in {NAMES[idx]} was from {reference[idx]:g} to {x[idx]:g}."
    else:
        explanation = f"Learning from {basis}. Signal rules apply while the local model gathers 12 minutes."
    if score >= CUTOFF:
        explanation += f" The strongest signal scored {score:.3f} against the {CUTOFF:.2f} review threshold."
    return dict(
        score=score,
        trigger=score >= CUTOFF,
        title=title,
        explanation=explanation,
        advice=advice,
        metrics=dict(zip(NAMES, x)),
        baseline=len(prior),
        reference=dict(zip(NAMES, reference)),
        contributing=NAMES[idx],
        uncertain=True,
        prompt="aggregate-1",
        model="live-knn-1",
        cutoff=CUTOFF,
    )


def analyze(db, rows, changed=None):
    # analyze(): group rows by source and minute, then open cases — بيجمّع السجلات ويفتح أو يحدّث البلاغات من غير تكرار
    groups = defaultdict(lambda: defaultdict(list))
    for r in rows:
        groups[r["source"]][minute(r)].append(r)
    created = 0
    for source, minutes in groups.items():
        if changed is not None and source not in changed:
            continue
        memory = db.get("live_history", source) or {}
        first = min(minutes)
        last = max(minutes)
        history = [memory[t] for t in sorted(memory) if t < first]
        total = min(500, sum(map(len, minutes.values())))
        for stamp, batch in sorted(minutes.items()):
            batch.sort(key=lambda r: (instant(r["timestamp_utc"]), r["fingerprint"]))
            key = str(uuid5(NAMESPACE_URL, "trident/live/" + source + "/" + stamp))
            report = assess(source, batch, history)
            if not report["trigger"]:
                v = vector(batch)
                # Don't replace a complete past window with a partial retained tail.
                if stamp not in memory or memory[stamp][0] <= v[0]:
                    memory[stamp] = v
                history.append(memory[stamp])
            else:
                memory.pop(stamp, None)
            if stamp == last:
                db.put(
                    "feed_scores",
                    source,
                    dict(
                        report,
                        source=source,
                        latest=batch[-1]["timestamp_utc"],
                        count=len(batch),
                        total=total,
                        failures=report["metrics"]["failures"],
                        state="Review" if report["trigger"] else "Observe",
                    ),
                    True,
                )
            if changed is not None and stamp not in changed[source]:
                continue
            if not report["trigger"]:
                continue
            old = db.get("live_cases", key)
            if old and (
                old["score"] > report["score"]
                or old["count"] >= len(batch)
                and old["score"] == report["score"]
            ):
                continue
            evidence = sorted(
                batch,
                key=lambda r: (
                    r["kind"]
                    not in ("failure", "denied", "dns", "session", "registry", "wmi")
                    and r["code"] not in (1116, 1118, 1119),
                    r["timestamp_utc"],
                ),
            )[:12]
            case = dict(
                report,
                id=key,
                source=source,
                start=stamp,
                latest=batch[-1]["timestamp_utc"],
                count=len(batch),
                evidence=evidence,
                brief_local=report["explanation"]
                + " Evidence "
                + ", ".join(r.get("event_id", r["fingerprint"]) for r in evidence),
                opened=old["opened"] if old else now(),
                state="open",
                revision=old["revision"] + 1 if old else 1,
            )
            db.put("live_cases", key, case, True)
            db.log(
                actor="detector",
                live_case=key,
                revision=case["revision"],
                score=case["score"],
            )
            created += int(not old)
        db.put(
            "live_history", source, {t: memory[t] for t in sorted(memory)[-240:]}, True
        )
    return created
