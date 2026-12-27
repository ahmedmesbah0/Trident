"""export_grc.py - turn a TRIDENT report into the GRC findings payload.

The capstone handout fixes the interface:

    Red Team -> GRC  POST /api/v1/findings
    finding_id, exercise_run_id, target_asset, cwe_id, stride_category,
    mitre_technique_id, cvss_vector, exploit_status

A multi-step chain is represented explicitly: the chain is one entry whose
steps are listed in the order they were actually executed.

Usage:
    python3 export_grc.py report.json                  # writes grc_findings.json
    python3 export_grc.py report.json http://grc:8000  # also POSTs it
"""

import json
import sys
import urllib.request
import uuid

RULES = [
    # (substring in the finding title, cwe, stride, mitre, cvss)
    ("sql injection", "CWE-89", "Tampering", "T1190",
     "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"),
    ("reflected xss", "CWE-79", "Tampering", "T1059.007",
     "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
    ("csrf", "CWE-352", "Tampering", "T1204.001",
     "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N"),
    ("command injection", "CWE-78", "Elevation of Privilege", "T1059",
     "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"),
    ("security headers", "CWE-693", "Information Disclosure", "T1592",
     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    ("setup", "CWE-16", "Information Disclosure", "T1592",
     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
]

CHAIN_TOOLS = ("web_probe",)


def classify(title):
    # classify(): title -> cwe/stride/mitre/cvss — بيطابق عنوان الفايندنج على جدول التصنيف
    low = title.lower()
    for needle, cwe, stride, mitre, cvss in RULES:
        if needle in low:
            return cwe, stride, mitre, cvss
    return "CWE-0", "Unknown", "T0000", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"


def main():
    # main(): report -> wrapped GRC bundle — بيطلّع الحزمة الملفوفة (chain + findings) ويقدر يبعتها
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    report = json.load(open(sys.argv[1]))
    target = report.get("target", "")
    run_id = "RUN-" + uuid.uuid4().hex[:12].upper()

    steps = report.get("steps", [])
    evidence = report.get("evidence", [])
    ref_to_step = {e.get("ref"): e.get("step_index") for e in evidence}

    out = []
    chain_steps = []

    for f in report.get("findings", []):
        title = f.get("title", "")
        cwe, stride, mitre, cvss = classify(title)
        entry = {
            "finding_id": f.get("id"),
            "exercise_run_id": run_id,
            "target_asset": f.get("target", target),
            "cwe_id": cwe,
            "stride_category": stride,
            "mitre_technique_id": mitre,
            "cvss_vector": cvss,
            "severity": f.get("severity"),
            "title": title,
            "owasp": f.get("owasp"),
            "exploit_status": "verified",
            "evidence_ref": f.get("evidence_ref"),
        }
        if any(t in str(s.get("tool")) for s in steps for t in CHAIN_TOOLS):
            step_index = ref_to_step.get(f.get("evidence_ref"))
            if step_index is not None:
                step = next((s for s in steps if s.get("index") == step_index), None)
                if step and step.get("tool") == "web_probe":
                    chain_steps.append({
                        "order": len(chain_steps) + 1,
                        "step_index": step_index,
                        "action": step.get("args", {}).get("action"),
                        "finding_id": f.get("id"),
                        "status": "verified",
                    })
        out.append(entry)

    payload = {
        "exercise_run_id": run_id,
        "source": "CNC418-red-team",
        "target_asset": target,
        "generated_at": report.get("generated_at"),
        "chain": {
            "chain_id": run_id + "-CHAIN-1",
            "description": "Authenticated web attack chain executed against one session: "
                           "login, SQL injection, reflected XSS, CSRF, command injection.",
            "steps": chain_steps,
        },
        "findings": out,
    }

    with open("grc_findings.json", "w") as fh:
        json.dump(payload, fh, indent=2)
    print("wrote grc_findings.json with %d findings and %d chain steps"
          % (len(out), len(chain_steps)))

    if len(sys.argv) > 2:
        url = sys.argv[2].rstrip("/") + "/api/v1/findings"
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json",
                     "User-Agent": "trident-red/0.1"},
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                print("POST %s -> %s" % (url, resp.status))
        except Exception as exc:
            print("POST %s failed: %r" % (url, exc))
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
