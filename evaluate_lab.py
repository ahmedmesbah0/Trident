"""T-0019 and T-0020. Scores the labelled windows of the live lab.

evaluate_lab.py MANIFEST             chooses model and threshold on the validation runs. Held-out runs are not scored.
evaluate_lab.py MANIFEST CHOICE.json scores the held-out runs once with that choice.

DATABASE_URL points at the dataset store. RULE_LIMITS holds the limits the SOC runs with.

Rules: the deployed correlation rules, replayed over each run by itself. A window counts as detected when a rule completes in it.
Model: one Isolation Forest per feed, fitted on harmless training windows only, alone (forest) or with the distance to the nearest
one (hybrid, as in blue/baseline.py). The harmful training windows are used by neither, they only document the balance.
Threshold: best recall with at most 5% false alarms of the model on validation, then fewest false alarms, then the higher one.
Live: what runs on the SOC today, blue/live.py with its fixed cutoff, given the harmless training windows as history."""

import json
import os
import platform
import sys
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import NearestNeighbors

from blue.correlation import matches
from blue.evaluation import metrics
from blue.live import NAMES, assess, minute, vector
from blue.store import Store

SEED = 411
BUDGET = 0.05
SWEEP = (0.45, 0.50, 0.55, 0.60, 0.65, 0.70, 0.75, 0.80, 0.85, 0.90)
SPLITS = ("train", "validation", "held-out")
FEATURES = NAMES + ("distinct users", "mean DNS entropy")  # the list of TDR 5.5


def features(rows):
    """Numbers only. No label, run, variant, name or address enters the model."""
    # features(): numeric vector — بيطلّع أرقام بس، لا أسماء ولا عناوين تدخل الموديل
    names = [r["dns_entropy"] for r in rows if r.get("qname")]
    return vector(rows) + [len({r["user"] for r in rows if r.get("user")}), sum(names) / len(names) if names else 0]


def dataset(db, manifest):
    """Checked windows. Refuses a run in two splits, a shared or missing record, and a window of more than one feed or minute."""
    # dataset(): validated windows — بيتأكد من النوافذ ويرفض التسريب والتكرار والناقص
    seen, split_of, out = set(), {}, []
    for w in manifest:
        ids = w["event_ids"]
        if (
            not w["run"]
            or w["split"] not in SPLITS
            or split_of.setdefault(w["run"], (w["split"], w["label"])) != (w["split"], w["label"])
            or not ids
            or len(set(ids)) != len(ids)
            or seen.intersection(ids)
            or type(w["label"]) is not int
            or w["label"] not in (0, 1)
        ):
            raise ValueError("run leakage, duplicate, empty window or missing label")
        seen.update(ids)
        rows = [db.get("events", i) for i in ids]
        if None in rows or any((db.get("tags", i) or {}).get("X-Exercise-Run-ID") != w["run"] for i in ids):
            raise ValueError("evidence run mismatch")
        if len({(r["source"], r["device"], minute(r)) for r in rows}) != 1:
            raise ValueError("expected one source and UTC minute")
        out.append(dict(w, source=rows[0]["source"], minute=minute(rows[0]), rows=rows, x=features(rows)))
    for split in SPLITS:
        if {w["label"] for w in out if w["split"] == split} != {0, 1}:
            raise ValueError("need both classes in all splits")
    train = [w["label"] for w in out if w["split"] == "train"]
    if sum(train) * 2 != len(train):
        raise ValueError("balance training windows")
    return out


def replay(windows, limits, admins):
    """Marks each window in which a deployed rule completes, using only the records of its own run."""
    # replay(): mark rule hits — بيعلّم كل نافذة اتكشفت بقاعدة من قواعد السوك
    runs = defaultdict(list)
    for w in windows:
        runs[w["run"]].append(w)
    for group in runs.values():
        found = defaultdict(set)
        for rule, _, evidence in matches([r for w in group for r in w["rows"]], limits, admins):
            found[evidence[-1]["event_id"]].add(rule)
        for w in group:
            w["rules"] = sorted(set().union(*(found[i] for i in w["event_ids"])))


def score(windows):
    """Adds the model scores. Fitted on harmless training windows of the same feed only."""
    # score(): add model scores — بيضيف درجات النموذج لكل نافذة
    for source in {w["source"] for w in windows}:
        mine = [w for w in windows if w["source"] == source]
        known = [w for w in mine if w["split"] == "train" and w["label"] == 0]
        x = np.array([w["x"] for w in known], dtype=float)
        scale = np.maximum(np.ptp(x, axis=0), 1.0)
        forest = IsolationForest(n_estimators=200, random_state=SEED).fit(x)
        near = NearestNeighbors(n_neighbors=1).fit(x / scale)
        # The live scorer has an eight-number history and sees it in time order.
        history = [vector(w["rows"]) for w in sorted(known, key=lambda w: w["minute"])]
        for w in mine:
            v = np.array([w["x"]], dtype=float)
            plain = -forest.score_samples(v)[0]
            distance = near.kneighbors(v / scale)[0][0, 0]
            rows = sorted(w["rows"], key=lambda r: r["timestamp_utc"])
            w["scores"] = dict(
                forest=round(float(plain), 6),
                hybrid=round(float(1 - (1 - plain) * np.exp(-distance)), 6),
                live=assess(source, rows, history)["score"],
            )


def layers(windows, model, threshold):
    # layers(): metrics per layer — بيحسب المقاييس للقواعد والموديل والمدمج والسوك الحي
    y = [w["label"] for w in windows]
    rules = [bool(w["rules"]) for w in windows]
    ml = [w["scores"][model] >= threshold for w in windows]
    live = [w["scores"]["live"] >= 0.80 for w in windows]
    return dict(
        rules=metrics(y, rules),
        ml=metrics(y, ml),
        combined=metrics(y, [a or b for a, b in zip(rules, ml)]),
        live_soc=metrics(y, [a or b for a, b in zip(rules, live)]),
    )


def choose(windows):
    # choose(): pick model+threshold — بيختار الموديل والعتبة على الـ validation تحت ميزانية الإنذار
    val = [w for w in windows if w["split"] == "validation"]
    sweep = {m: {str(t): layers(val, m, t) for t in SWEEP} for m in ("forest", "hybrid")}
    allowed = [(m, t) for m in sweep for t in SWEEP if sweep[m][str(t)]["ml"]["fpr"] <= BUDGET]
    if not allowed:
        raise SystemExit("no threshold keeps the false alarms of the model within the budget")
    key = lambda c: (sweep[c[0]][str(c[1])]["ml"]["recall"], -sweep[c[0]][str(c[1])]["ml"]["fpr"], c[1], c[0])
    model, threshold = max(allowed, key=key)
    return dict(model=model, threshold=threshold, budget=BUDGET, validation=sweep)


def final(windows, choice):
    # final(): held-out results — بيحسب النتايج على الـ held-out بالاختيار المجمّد
    held = [w for w in windows if w["split"] == "held-out"]
    pick = lambda rows: layers(rows, choice["model"], choice["threshold"])
    groups = {k: [w for w in held if w["platform"] == k] for k in sorted({w["platform"] for w in held})}
    caught = lambda w: dict(rules=bool(w["rules"]), ml=w["scores"][choice["model"]] >= choice["threshold"], live=w["scores"]["live"] >= 0.80)
    variants = defaultdict(lambda: Counter())
    for w in held:
        c, key = caught(w), f"{w['platform']}/{w['variant']}"
        variants[key].update(windows=1, rules=c["rules"], ml=c["ml"], combined=c["rules"] or c["ml"], live_soc=c["rules"] or c["live"], harmful=w["label"])
    return dict(held_out=pick(held), by_platform={k: pick(v) for k, v in groups.items()}, by_variant={k: dict(v) for k, v in sorted(variants.items())})


def main(manifest, choice=None):
    # main(): run evaluation — بيحمّل البيانات، يعيد التشغيل، يحسب الدرجات، ويرجّع النتيجة
    db = Store()
    with db.transaction():
        windows = dataset(db, json.loads(Path(manifest).read_text()))
    limits = json.loads(os.environ["RULE_LIMITS"])
    replay(windows, limits, set(filter(None, os.getenv("ADMIN_AUIDS", "").split(","))))
    score(windows)
    counts = Counter((w["platform"], w["source"], w["split"], w["label"]) for w in windows)
    result = dict(
        seed=SEED, python=platform.python_version(), sklearn=sklearn.__version__, rule_limits=limits, features=FEATURES,
        counts=[dict(platform=p, source=s, split=t, label=l, windows=n) for (p, s, t, l), n in sorted(counts.items())],
    )
    if choice is None:
        return dict(result, **choose(windows))
    frozen = json.loads(Path(choice).read_text())
    if any(frozen[k] != json.loads(json.dumps(result[k])) for k in ("rule_limits", "features", "counts")):
        raise SystemExit("the data or the rules changed after the choice")
    shown = ("run", "platform", "source", "minute", "split", "label", "variant", "x", "rules", "scores")
    return dict(frozen, **final(windows, frozen), windows=[{k: w[k] for k in shown} | dict(events=len(w["rows"])) for w in windows])


if __name__ == "__main__":
    print(json.dumps(main(*sys.argv[1:]), indent=1))
