"""Measured precision of each correlation rule, for the automatic response. Usage: confidence.py RESULT.json > evaluation-rules.json

Counts every labelled window of T-0019. The rules are fixed text with fixed limits and were not fitted on any split.
Confidence is (TP + 1) / (TP + FP + 2), Laplace's rule of succession: few examples cannot reach a high value, even without one
false alarm. The threshold 0.90 needs at least eight correct alarms and no wrong one."""
import json
import sys
from collections import Counter

windows = json.load(open(sys.argv[1], encoding="utf-8"))["windows"]
right, wrong = Counter(), Counter()
for w in windows:
    (right if w["label"] else wrong).update(w["rules"])
rules = {
    r: dict(tp=right[r], fp=wrong[r], confidence=round((right[r] + 1) / (right[r] + wrong[r] + 2), 3))
    for r in sorted(right | wrong)
}
print(json.dumps(dict(source="T-0020", windows=len(windows), threshold=0.9, rules=rules), indent=1))
