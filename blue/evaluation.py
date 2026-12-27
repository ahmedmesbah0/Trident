from functools import lru_cache

from .baseline import dataset, scores


def metrics(truth, pred):
    # metrics(): confusion matrix plus precision/recall/F1 — بيحسب مقاييس دقة الكشف من الحقيقة والتوقع
    tp, tn, fp, fn = [
        sum(a == y and b == p for a, b in zip(truth, pred, strict=True))
        for y, p in [(1, 1), (0, 0), (0, 1), (1, 0)]
    ]

    def div(a, b):
        # div(): safe divide, None on zero denominator — بيقسم وبيرجع None لو المقام صفر
        return round(a / b, 6) if b else None

    return dict(
        tp=tp,
        tn=tn,
        fp=fp,
        fn=fn,
        precision=div(tp, tp + fp),
        recall=div(tp, tp + fn),
        f1=div(2 * tp, 2 * tp + fp + fn),
        accuracy=div(tp + tn, len(truth)),
        fpr=div(fp, fp + tn),
    )


def predictions(split, scorer=scores):
    # predictions(): score a split's rows with the model — بيحط سكور الموديل على صفوف المجموعة
    rows, t = dataset(split)
    for r, s in zip(rows, scorer([r["x"] for r in rows])):
        r.update(score=s)
    return rows, t


def evaluate(data, threshold):
    # evaluate(): rule vs model vs combined at a threshold — بيقارن القاعدة والموديل والدمج عند عتبة
    rows, t = data
    actual = [t[r["run"]] for r in rows]
    rule = [r["rule"] for r in rows]
    ml = [r["score"] >= threshold for r in rows]
    return dict(
        rule=metrics(actual, rule),
        model=metrics(actual, ml),
        combined=metrics(actual, [a or b for a, b in zip(rule, ml)]),
    )


@lru_cache
def tune():
    # tune(): sweep thresholds, pick best under the FPR cap — بيجرب عتبات ويختار الأحسن تحت حد الإنذار الكاذب
    data = predictions("validation")
    sweep = {t: evaluate(data, t) for t in [0.45, 0.52, 0.56, 0.58, 0.60, 0.62, 0.65]}
    valid = [t for t, m in sweep.items() if m["combined"]["fpr"] <= 0.05]
    return max(
        valid,
        key=lambda t: (
            sweep[t]["combined"]["recall"],
            sweep[t]["model"]["recall"],
            -sweep[t]["combined"]["fpr"],
            t,
        ),
        default=None,
    ), sweep
