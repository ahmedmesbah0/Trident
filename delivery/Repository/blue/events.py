import hashlib
import math
from collections import Counter
from datetime import datetime, timezone
from uuid import NAMESPACE_OID, uuid5

from .store import encode, now


def instant(t):
    # instant(): parse a tz-aware timestamp to UTC — بيحوّل الوقت لتوقيت عالمي مضبوط
    d = datetime.fromisoformat(t)
    if not d.tzinfo:
        raise ValueError
    return d.astimezone(timezone.utc)


def ingest(db, raw, adapter=lambda x: x):
    # ingest(): validate and dedupe a raw event or quarantine it — بيتأكد من الحدث ويخزنه أو يعزله لو باظ
    try:
        r = adapter(raw).copy()
        for k in ["vendor", "host_id", "raw_log", "timestamp_utc"]:
            if not isinstance(r[k], str) or not r[k].strip():
                raise ValueError
        tags = r.pop("tags", {})
        if not isinstance(tags, dict):
            raise ValueError
        d = instant(r["timestamp_utc"])
        key = r.get("event_id") or str(uuid5(NAMESPACE_OID, encode(r)))
        if not isinstance(key, str):
            raise ValueError
        for k in [
            "src_ip",
            "dst_ip",
            "process",
            "user",
            "mitre_hint",
            "parent",
            "outcome",
        ]:
            r.setdefault(k, None)
        r.update(
            event_id=key,
            original_time=r["timestamp_utc"],
            timestamp_utc=d.isoformat().replace("+00:00", "Z"),
        )
        old = db.get("events", key)
        r["received_utc"] = old["received_utc"] if old else now()
        code = db.put("events", key, r)
        if code != 409:
            db.put("tags", key, tags, True)
        return code
    except (TypeError, KeyError, AttributeError, ValueError, OverflowError) as exc:
        db.put(
            "quarantine",
            hashlib.sha256(str(raw).encode()).hexdigest(),
            dict(reason=type(exc).__name__, at=now()),
        )
        return 422


def entropy(s):
    # entropy(): Shannon entropy of a string — بيحسب العشوائية في النص
    return -sum(n / len(s) * math.log2(n / len(s)) for n in Counter(s).values())


def name_entropy(name):
    """Entropy of the longest label. A whole name scores high just by being long, and the data of a tunnel sits in one label."""
    # name_entropy(): entropy of the longest DNS label — بيقيس عشوائية أطول جزء في الاسم
    return entropy(max(name.rstrip(".").split("."), key=len))


names = ["failures", "users", "dns_entropy", "unusual_jobs"]


def features(events):
    # features(): four counts used as the ML feature vector — بيطلع أربع أرقام يتدرب عليها الموديل
    return [
        sum(e.get("kind") == "failure" for e in events),
        len({e["user"] for e in events if e.get("user")}),
        max((entropy(e.get("dns", "")) for e in events), default=0),
        sum(e.get("process") in ("test-job", "unusual") for e in events),
    ]
