import random
from functools import lru_cache

from sklearn.ensemble import IsolationForest

from .events import features
from .lab import assets
from .rules import match

seed = 411


def scenario(platform, bad=True, noise=0, shift=False):
    # scenario(): build a synthetic event sequence — بيعمل سلسلة أحداث وهمية للسيناريو
    role = {"windows": "client", "network": "web", "linux": "linux"}[platform]
    host = next(k for k, p in assets.items() if p["role"] == role)

    def event(i, v, **kw):
        # event(): make one fixture event row — بيعمل صف حدث واحد للفكشر
        return dict(
            host_id=host,
            timestamp_utc=f"2026-12-01T10:00:{i:02}Z",
            vendor=v,
            raw_log=v + " fixture " + str(i),
            **kw,
        )

    if platform == "network":
        return [
            event(
                1,
                "FortiGate",
                dns=("abc123" if shift else "abcdefghijklmnop1234")
                if bad
                else "example" + "xyz"[:noise],
                src_ip="192.0.2.55",
            ),
            event(2, "Cisco", kind="connection", src_ip="192.0.2.55"),
        ]
    if platform == "windows":
        n = (2 if shift else 4 + noise) if bad else noise
        return [
            event(i, "Windows", kind="failure", user="test-user") for i in range(n)
        ] + [event(9, "Windows", kind="session", user="test-user")]
    return [event(1, "Linux", process="scheduler", user="test-user")] + [
        event(
            i + 2,
            "Linux",
            process=("unusual" if shift else "test-job")
            if bad
            else ("unusual" if noise == 2 and i == 0 else "backup"),
            user="test-user",
        )
        for i in range(1 + noise)
    ]


def dataset(split):
    # dataset(): build labeled train/test rows — بيبني صفوف التدريب والاختبار بالليبلز
    rng = random.Random(str(seed) + split)
    rows = []
    truth = {}
    for p in ("network", "windows", "linux"):
        for i in range(80):
            key = f"{split}-{p}-{i}"
            bad = i % 2 == 1
            seq = scenario(
                p,
                bad,
                rng.randrange(3),
                split == "drift" or (split == "test" and i >= 72),
            )
            rows.append(
                dict(run=key, platform=p, x=features(seq), rule=bool(match(seq)))
            )
            truth[key] = bad
    return rows, truth


@lru_cache
def model():
    # model(): fit isolation forest on benign — بيدرّب الموديل على الأحداث السليمة
    rows, truth = dataset("train")
    return IsolationForest(n_estimators=80, random_state=seed).fit(
        [r["x"] for r in rows if not truth[r["run"]]]
    )


def forest_scores(xs):
    # forest_scores(): anomaly scores from the forest — بيطلع درجات الشذوذ من الموديل
    return (-model().score_samples(xs)).round(6).tolist()


@lru_cache
def reference():
    """Learn feature scales and nearest benign patterns from training only."""
    # reference(): learn scales and nearest benign — بيتعلّم المقاييس وأقرب نمط سليم
    import numpy as np
    from sklearn.neighbors import NearestNeighbors

    rows, labels = dataset("train")
    x = np.array([r["x"] for r in rows if not labels[r["run"]]], dtype=float)
    scale = np.maximum(np.ptp(x, axis=0), 1.0)
    return scale, NearestNeighbors(n_neighbors=1, algorithm="kd_tree").fit(x / scale)


def scores(xs):
    # scores(): blend forest and distance novelty — بيدمج درجة الموديل مع بُعد الجدّة
    # Forest scores saturate outside the fitted range. Distance adds novelty there.
    import numpy as np

    if not len(xs):
        return []
    scale, neighbors = reference()
    distance = neighbors.kneighbors(np.asarray(xs) / scale)[0][:, 0]
    forest = np.array(forest_scores(xs))
    return (1 - (1 - forest) * np.exp(-distance)).round(6).tolist()
