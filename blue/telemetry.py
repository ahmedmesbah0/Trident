"""Strictly redacted real telemetry, separate from simulation and incident tables."""

from datetime import timedelta
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .events import instant
from .live import analyze, minute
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
        # timestamp(): reject clocks ahead and normalize to Z — بيرفض الوقت اللي قدام ويظبط صيغته
        d = instant(t)
        if d > instant(now()) + timedelta(minutes=5):
            raise ValueError("clock ahead")
        return d.isoformat().replace("+00:00", "Z")


def save(db, rows):
    # save(): store observations, dedup, trim rolling history — بيخزن الملاحظات ويشيل التكرار ويقص القديم
    result = {"new": 0, "duplicates": 0, "conflicts": 0}
    changed = {}
    for row in rows:
        status = db.put("observations", row.fingerprint, row.model_dump())
        if status == 201:
            changed.setdefault(row.source, set()).add(minute(row.model_dump()))
        result[{201: "new", 200: "duplicates", 409: "conflicts"}[status]] += 1
    for source in {r.source for r in rows}:
        db.put("feed_contact", source, {"at": now()}, True)
    result["incidents"] = analyze(db, db.all("observations"), changed) if changed else 0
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
