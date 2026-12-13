"""Compare model versions with the same validation budget and untouched labels."""

import json
from pathlib import Path

from blue.baseline import forest_scores, scores
from blue.evaluation import evaluate, predictions, tune


def benchmark():
    threshold, sweep = tune()
    assert threshold is not None
    original = json.loads(
        next(Path("evidence/T-0013").glob("*/result.json")).read_text()
    )["actual"]
    out = dict(
        validation=sweep, threshold=threshold, original_cutoff=original["threshold"]
    )
    for split in ("test", "drift"):
        out[split] = {}
        for name, fn, t in [
            ("forest-v1", forest_scores, original["threshold"]),
            ("hybrid-v2", scores, threshold),
        ]:
            data = predictions(split, fn)
            out[split][name] = evaluate(data, t)
            out[split][name]["by_platform"] = {
                p: evaluate(([r for r in data[0] if r["platform"] == p], data[1]), t)[
                    "model"
                ]
                for p in ("windows", "linux", "network")
            }
    return out


if __name__ == "__main__":
    print(json.dumps(benchmark(), indent=2))
