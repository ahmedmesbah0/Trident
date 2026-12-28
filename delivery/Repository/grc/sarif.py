"""SARIF 2.1.0 intake profile (SRS M01-04).

A SARIF log is accepted only when every result carries the same deterministic evidence the JSON contract needs.
Nothing is inferred: a result without verified proof is rejected as a whole log (anti-hallucination gate, M04-03).
Field lookup order for each value: result.properties, then rule.properties, then run.properties.
"""

FIELDS = ("exercise_run_id", "target_asset", "mitre_technique_id", "cwe_id", "stride_category", "cvss_vector",
          "exploit_status", "verified_poc", "chain_steps")


def is_sarif(doc):
    # is_sarif(): guess whether a document is a SARIF log — بيخمّن لو المستند SARIF من المفاتيح بتاعته
    return isinstance(doc, dict) and ("runs" in doc or "$schema" in doc and "sarif" in str(doc["$schema"]).lower())


def convert(doc):
    """Return a list of finding payloads for the JSON contract. Raises ValueError with a safe message."""
    # convert(): turn a SARIF log into finding payloads — بيحوّل لوج الـ SARIF لفايندنجز وبيرفض أي نتيجة ناقصة دليل
    if not isinstance(doc, dict) or doc.get("version") != "2.1.0":
        raise ValueError("SARIF version must be 2.1.0")
    runs = doc.get("runs")
    if not isinstance(runs, list) or not runs:
        raise ValueError("SARIF log has no runs")
    out = []
    for run in runs:
        if not isinstance(run, dict) or not isinstance(run.get("results"), list):
            raise ValueError("SARIF run without results")
        rules = {r.get("id"): r for r in (run.get("tool", {}).get("driver", {}).get("rules") or []) if isinstance(r, dict)}
        for result in run["results"]:
            if not isinstance(result, dict):
                raise ValueError("Invalid SARIF result")
            sources = [result.get("properties") or {}, (rules.get(result.get("ruleId")) or {}).get("properties") or {},
                       run.get("properties") or {}]
            if not all(isinstance(s, dict) for s in sources):
                raise ValueError("SARIF properties must be objects")
            item = {}
            for name in FIELDS:
                for src in sources:
                    if name in src:
                        item[name] = src[name]
                        break
            finding_id = result.get("guid") or sources[0].get("finding_id")
            if not isinstance(finding_id, str) or not finding_id.strip():
                raise ValueError("SARIF result needs guid or properties.finding_id")
            missing = [n for n in FIELDS if n not in item]
            if missing:
                raise ValueError("SARIF result missing evidence fields: " + ", ".join(missing))
            item.update(finding_id=finding_id, schema_version="1.0")
            out.append(item)
    if not out:
        raise ValueError("SARIF log has no results")
    return out
