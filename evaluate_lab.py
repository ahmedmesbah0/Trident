"""Offline T-0019/T-0020. Input is a reviewed manifest, never generated runs."""

import json
import platform
import sys
from collections import Counter
from pathlib import Path

import sklearn
from sklearn.ensemble import IsolationForest

from blue.evaluation import metrics
from blue.live import minute, vector
from blue.store import Store


def dataset(db, manifest):
    selected = set()
    splits = {}
    groups = {"train": [], "validation": [], "held-out": []}
    counts = Counter()
    for w in manifest:
        run = w["run"]
        split = w["split"]
        ids = w["event_ids"]
        if (
            not run
            or splits.setdefault(run, split) != split
            or not ids
            or len(set(ids)) != len(ids)
            or selected.intersection(ids)
            or type(w["label"]) is not int
            or w["label"] not in (0, 1)
        ):
            raise ValueError("run leakage, duplicate, empty window or missing label")
        selected.update(ids)
        rows = [db.get("events", i) for i in ids]
        if any((db.get("tags", i) or {}).get("X-Exercise-Run-ID") != run for i in ids):
            raise ValueError("evidence run mismatch")
        if len({(r["source"], r["device"], minute(r)) for r in rows}) != 1:
            raise ValueError("expected one source and UTC minute")
        source = rows[0]["source"]
        counts[(split, source, w["label"])] += 1
        groups[split].append((vector(rows), w["label"], ids))
    return groups, [
        dict(split=k[0], source=k[1], label=k[2], windows=v) for k, v in counts.items()
    ]


def evaluate(groups, hits):
    for group in groups.values():
        if {r[1] for r in group} != {0, 1}:
            raise ValueError("need both classes in all splits")
    train = groups["train"]
    if sum(r[1] for r in train) * 2 != len(train):
        raise ValueError("balance training windows")
    model = IsolationForest(random_state=411).fit([r[0] for r in train])

    def score(split):
        data = groups[split]
        y = [r[1] for r in data]
        rules = [bool(hits.intersection(r[2])) for r in data]
        scores = (-model.score_samples([r[0] for r in data])).tolist()

        def report(t):
            ml = [v >= t for v in scores]
            return dict(
                rules=metrics(y, rules),
                ml=metrics(y, ml),
                combined=metrics(y, [a or b for a, b in zip(rules, ml)]),
            )

        return report

    val = score("validation")
    sweep = {t: val(t) for t in (0.45, 0.52, 0.56, 0.58, 0.60, 0.62, 0.65)}
    possible = [t for t, v in sweep.items() if v["combined"]["fpr"] <= 0.05]
    threshold = max(
        possible,
        key=lambda t: (sweep[t]["combined"]["recall"], -sweep[t]["combined"]["fpr"], t),
        default=None,
    )
    return dict(
        seed=411,
        sklearn=sklearn.__version__,
        python=platform.python_version(),
        validation=sweep,
        threshold=threshold,
        held_out=score("held-out")(threshold) if threshold else None,
    )


if __name__ == "__main__":
    db = Store()
    with db.transaction():
        groups, counts = dataset(db, json.loads(Path(sys.argv[1]).read_text()))
        hits = {
            c["evidence"][-1]["event_id"] for c in db.all("live_cases") if c.get("rule")
        }
    print(json.dumps(dict(counts=counts, **evaluate(groups, hits)), indent=2))
