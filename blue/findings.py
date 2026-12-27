from jsonschema import ValidationError, validate

from .lab import sample
from .profiles import contract


def joined(db, f):
    # joined(): every chain step ties to the target host and run — بيتأكد إن خطوات الدليل كلها على نفس الجهاز والتمرين
    for step in f["chain_steps"]:
        key = step["evidence"]
        if (db.get("events", key) or {}).get("host_id") != f["target_asset"] or (
            db.get("tags", key) or {}
        ).get("X-Exercise-Run-ID") != f["exercise_run_id"]:
            return False
    return True


def receive(db, data, *, lab=False):
    # receive(): validate a SARIF/finding and store it — بيستقبل نتيجة الفريق الأحمر ويتأكد منها ويخزنها
    try:
        if "runs" in data:
            if data["version"] != "2.1.0":
                return 422
            (run,) = data["runs"]
            if not run["tool"]["driver"]["name"]:
                return 422
            (result,) = run["results"]
            if not result["message"]["text"]:
                return 422
            data = result["properties"]
        validate(data, contract("finding"))
        # Only the supplied lab attestation is trusted. Never dereference peer URLs.
        if lab:
            if not joined(db, data):
                return 422
        elif data != sample["finding"]:
            return 422
        code = db.put("findings", data["finding_id"], data)
        if code == 201:
            db.log(actor="red", finding=data["finding_id"], linked=joined(db, data))
        return code
    except (KeyError, TypeError, ValueError, ValidationError):
        return 422
