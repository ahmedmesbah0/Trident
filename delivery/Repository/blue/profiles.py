import json
import time
from datetime import datetime
from pathlib import Path

import httpx
from jsonschema import ValidationError, validate

from .lab import assets
from .store import now


def contract(name):
    # contract(): load a JSON schema file by name — بيقرا سكيمة الـ JSON من الملف
    return json.loads(Path("contracts/" + name + ".json").read_text())


def lookup(key, client=None):
    # lookup(): fetch and validate an asset profile, HTTP or fixture — بيجيب بيانات الأصل ويتأكد منها
    start = time.perf_counter()
    result = dict(source="HTTP" if client else "fixture", profile=None)
    try:
        p = (
            client.get("/api/v1/assets/profile", params={"asset_id": key}, timeout=0.5)
            .raise_for_status()
            .json()
            if client
            else assets[key]
        )
        validate(p, contract("profile"))
        if p["asset_id"] != key:
            raise ValueError
        result.update(profile=p, fetched=now(), version=p.get("version", "unknown"))
    except (KeyError, httpx.HTTPError, ValueError, ValidationError) as exc:
        result.update(error=type(exc).__name__)
    result["ms"] = round((time.perf_counter() - start) * 1000, 3)
    return result


def fresh(result, ttl=300):
    # fresh(): True while a profile is within its TTL — بيقول لو البيانات لسه جديدة في مدتها
    return (
        bool(result.get("profile"))
        and 0
        <= (
            datetime.fromisoformat(now()) - datetime.fromisoformat(result["fetched"])
        ).total_seconds()
        < ttl
    )
