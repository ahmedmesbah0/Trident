# التقرير: بيكتب كل حاجة في ملف JSON واحد — الهدف، الخطوات، الأدلة، والفايندنجز اللي عدّت الفيريفاير.
"""reporter.py - the last step. Everything above it produces facts; this writes them down.

The report is one JSON file: what we ran against, every step, the evidence that
backs it, and the findings that survived the verifier.
"""

import json
from datetime import datetime, timezone


def build_report(config, target, steps, evidence, findings, stop_reason):
    # build_report(): assemble the report dict — بيجمّع الهدف والخطوات والأدلة والفايندنجز في ديكت واحد
    return {
        "engagement": config.get("engagement", ""),
        "target": target,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "model": config.get("models", []),
        "stop_reason": stop_reason,
        "summary": {
            "steps": len(steps),
            "evidence": len(evidence),
            "findings": len(findings),
        },
        "steps": steps,
        "evidence": [e.to_dict() for e in evidence],
        "findings": [f.to_dict() for f in findings],
    }


def write_report(path, report):
    # write_report(): write JSON to disk — بيكتب التقرير ملف JSON على القرص
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)
    return path
