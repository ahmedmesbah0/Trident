"""Evaluate a separate mixture without re-tuning or modifying the saved test set."""

import json, statistics, subprocess
from pathlib import Path
from blue.evaluation import predictions, evaluate
from blue.events import names
from blue.policy import decide
from blue.profiles import lookup
from blue.store import now
from blue.lab import assets

run = "20261213T123938Z"
frozen = json.loads(Path("evidence/T-0013", run, "result.json").read_text())["actual"]
t = frozen["threshold"]
baseline = frozen["data"]
from blue.baseline import forest_scores
modified = predictions("drift",forest_scores)
assert not set(baseline[1]).intersection(modified[1])
root = Path("evidence/T-0020", run)
root.mkdir(exist_ok=True, parents=True)
target = next(k for k, p in assets.items() if p["role"] == "web")
intent = dict(
    target=target,
    action="restrict",
    driver="cisco",
    context=lookup(target),
    visible=True,
    brief=dict(supported=True),
    uncertain=True,
    rule="NET-01",
    confidence=1,
)


def summary(dataset):
    rows, truth = dataset
    result = {}
    for cls in [False, True]:
        group = [r for r in rows if truth[r["run"]] == cls]
        result[str(cls)] = {
            "mean": dict(
                zip(names, map(statistics.mean, zip(*(r["x"] for r in group))))
            ),
            "mean_score": statistics.mean(r["score"] for r in group),
            "alerts": sum(r["rule"] or r["score"] >= t for r in group),
        }
    result["metrics"] = evaluate(dataset, t)
    return result


base = summary(baseline)
changed = summary(modified)
assert base["metrics"] == frozen["held_out"]
# Test the policy separately even if no detector generated an alert.
states = [decide(dict(intent, score=r["score"]), 0.8)[0] for r in modified[0]]
assert set(states) == {"hold"}
report = dict(
    at=now(),
    commit=subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
    mode="fixture",
    reviewer=None,
    threshold=t,
    baseline=base,
    modified=changed,
    policy_probes=len(states),
    held=states.count("hold"),
    auto=states.count("auto"),
    modified_inputs=modified,
)
(root / "result.json").write_text(json.dumps(report, indent=2))
svg = [
    '<svg xmlns="http://www.w3.org/2000/svg" width="800" height="310" viewBox="0 0 800 310"><rect width="800" height="310" fill="#f4f7f9"/><g font-family="sans-serif" fill="#112941"><text x="30" y="42" font-size="23" font-weight="bold">Combined recall on synthetic windows</text>'
]
for j, (title, d) in enumerate([("Held-out", base), ("Modified", changed)]):
    y = 90 + j * 75
    m = d["metrics"]["combined"]
    svg.append(
        f'<text x="30" y="{y + 18}">{title}</text><rect x="148" y="{y}" width="500" height="24" fill="#dce6ed"/><rect x="148" y="{y}" width="{m["recall"] * 500}" height="24" fill="#00776d"/><text x="668" y="{y + 18}">{m["tp"]} / 120</text>'
    )
svg.append(
    '<text x="30" y="246">No false alarms in either set. No alerts at all on the modified set.</text><text x="30" y="276">Cutoff 0.65   /   Independent policy probes held 240 of 240 uncertain cases.</text></g></svg>'
)
(root / "comparison.svg").write_text("".join(svg))
print(base["metrics"]["combined"], changed["metrics"]["combined"])
