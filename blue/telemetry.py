"""Strictly redacted real telemetry, separate from simulation and incident tables."""

from datetime import timedelta
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .baseline import scores
from .evaluation import tune
from .events import features, instant
from .store import now


class Observation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source: Literal[
        "Windows Security",
        "Windows Defender",
        "Windows Firewall",
        "Sysmon",
        "Ubuntu auth",
        "FortiGate",
        "Cisco",
    ]
    timestamp_utc: str
    code: int = Field(ge=0, le=9999999999, strict=True)
    kind: Literal[
        "failure",
        "session",
        "connection",
        "denied",
        "event",
        "dns",
        "registry",
        "wmi",
        "process",
    ]
    fingerprint: str = Field(pattern="^[a-f0-9]{64}$")
    dns_entropy: float = Field(default=0, ge=0, le=8, allow_inf_nan=False)

    @field_validator("timestamp_utc")
    @classmethod
    def timestamp(cls, t):
        d = instant(t)
        if d > instant(now()) + timedelta(minutes=5):
            raise ValueError("clock ahead")
        return d.isoformat().replace("+00:00", "Z")


def save(db, rows):
    result = {"new": 0, "duplicates": 0, "conflicts": 0}
    for row in rows:
        status = db.put("observations", row.fingerprint, row.model_dump())
        result[{201: "new", 200: "duplicates", 409: "conflicts"}[status]] += 1
    # Bounded rolling history per feed. No raw input or host identity is stored.
    for source in {r.source for r in rows}:
        records = sorted(
            (r for r in db.all("observations") if r["source"] == source),
            key=lambda r: instant(r["timestamp_utc"]),
            reverse=True,
        )
        for r in records[500:]:
            db.sql(
                "delete from records where kind='observations' and id=?",
                r["fingerprint"],
            )
    return result


def dashboard(rows):
    groups = {}
    for r in rows:
        groups.setdefault(r["source"], []).append(r)
    summary = []
    for source, events in sorted(groups.items()):
        latest = max(instant(e["timestamp_utc"]) for e in events)
        window = [
            e
            for e in events
            if (latest - instant(e["timestamp_utc"])).total_seconds() < 60
        ]
        x = features(window)
        x[2] = max(e["dns_entropy"] for e in window)
        summary.append(
            dict(
                source=source,
                total=len(events),
                latest=latest.isoformat(),
                count=len(window),
                failures=x[0],
                x=x,
            )
        )
    if summary:
        cutoff, _ = tune()
        for s, score in zip(summary, scores([s["x"] for s in summary])):
            if s["source"] in (
                "Windows Security",
                "Ubuntu auth",
                "FortiGate",
                "Cisco",
            ) and (s["failures"] or s["x"][2]):
                s.update(
                    score=score,
                    state="Review" if cutoff and score >= cutoff else "Observe",
                )
            else:
                s.update(score="N/A", state="Observe")
    return summary
