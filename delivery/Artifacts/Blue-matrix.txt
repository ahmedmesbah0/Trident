# Confusion matrix on the live lab

T-0020, SRS M06-02 and M06-05. Data: [T-0019](../../T-0019/20261226/README.md). Script: `evaluate_lab.py`, seed 411, Python 3.14, scikit-learn 1.10.

Model and threshold were chosen on 72 validation windows and committed in `718ab60`. The 84 held-out windows were scored after that, once.

## Held-out result

| Layer | TP | TN | FP | FN | Precision | Recall | F1 | Accuracy | False alarms |
|---|---|---|---|---|---|---|---|---|---|
| Rules | 23 | 41 | 1 | 19 | 0.958 | 0.548 | 0.697 | 0.762 | 0.024 |
| Model (Isolation Forest, 0.60) | 19 | 41 | 1 | 23 | 0.950 | 0.452 | 0.613 | 0.714 | 0.024 |
| **Rules or model** | **29** | **41** | **1** | **13** | **0.967** | **0.690** | **0.806** | **0.833** | **0.024** |
| Rules or live scorer, as the SOC runs today | 31 | 36 | 6 | 11 | 0.838 | 0.738 | 0.785 | 0.798 | 0.143 |

Counted by run instead of by minute, rules or model caught 26 of 36 harmful runs and flagged 1 of 36 harmless ones.

| Rules or model | TP | TN | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| Windows | 7 | 14 | 0 | 7 | 1.000 | 0.500 | 0.667 |
| Linux | 11 | 13 | 1 | 3 | 0.917 | 0.786 | 0.846 |
| Network | 11 | 14 | 0 | 3 | 1.000 | 0.786 | 0.880 |

## Threshold

![Recall and false alarms against the threshold](threshold.svg)

The rule for choosing was fixed in the code first: best recall of the model with at most 5% false alarms, which is one window of 36. Two models and ten thresholds were compared, all in [choice.json](choice.json). At 0.55 the forest finds 83% but raises 11% false alarms. At 0.65 it finds nothing.

## What the numbers say

- **The two layers cover each other on DNS.** The rule needs 20 queries under one parent. It missed 8 of 14 tunnel windows: slow ones, one in hex and those that split data over two labels. The model caught 5 of these 8 from the randomness of the names.
- **The model adds little on Windows.** It caught 1 of 14 spray windows. A forgotten password or a stale service login also makes many failures, so these are normal to it. The rule carries this feed, and it needs five users and a logon that succeeds.
- **A quiet cron change is a blind spot.** All 3 windows where nothing ran after the change were missed by both layers.
- **The one false alarm is cron maintenance by an administrator.** The records are the same as in an attack. Only a change calendar or a person can tell them apart.
- **The live scorer is stricter than the forest.** It catches every spray window but also flags 5 of 14 harmless Windows windows, such as a mistyped password. These open a case for a person. They never block anything.

## What this does not change

The forest is an offline result and does not run on the SOC. Automatic blocking stays off: a recall of 69% on one lab and one day is no basis for it. The live cutoff was not changed after seeing these numbers, because that would tune it on the test set.

**Limits.** 42 windows per class. One window more or less moves recall by 2.4 points. The labels come from Blue self-tests, not from the Red Team.
