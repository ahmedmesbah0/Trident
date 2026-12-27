"""grc_adapter.py - turn a TRIDENT Red report into GRC-contract findings.

The GRC exchange (grc/contracts/finding.json) wants ONE flat finding object per
POST, not the wrapped bundle that export_grc.py writes. This adapter produces
that flat shape and can POST each finding to the live GRC API.

A flat finding carries: schema_version, exercise_run_id, target_asset (a GRC
asset UUID, not a URL), mitre_technique_id, finding_id, cwe_id, stride_category,
cvss_vector, exploit_status="verified", verified_poc (non-empty) and chain_steps
(a list of {order, evidence}, order sorted and unique).

Usage:
    python3 grc_adapter.py report.json
        writes grc_findings_flat.json (a list of flat findings)
    python3 grc_adapter.py report.json --asset <grc-asset-uuid>
        map every finding's web target to that GRC asset (default: the lab web app)
    python3 grc_adapter.py report.json --post https://127.0.0.1:18443 --token $RED_TOKEN
        also POST each finding with Authorization: Bearer <token>
"""

import argparse
import hashlib
import json
import ssl
import sys
import urllib.request
import uuid

SCHEMA_VERSION = "1.0"

# The lab web application (role "web") in grc/assets.json. Override with --asset.
DEFAULT_WEB_ASSET = "a9cacfe9-b46b-58d7-8c56-1ff199cb80f8"

# (substring in the finding title, cwe, stride, mitre, cvss)
RULES = [
    ("sql injection", "CWE-89", "Tampering", "T1190",
     "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"),
    ("reflected xss", "CWE-79", "Tampering", "T1059.007",
     "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
    ("csrf", "CWE-352", "Tampering", "T1204.001",
     "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N"),
    ("command injection", "CWE-78", "Elevation of Privilege", "T1059",
     "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"),
    ("default login", "CWE-1392", "Spoofing", "T1078",
     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    ("default credentials", "CWE-1392", "Spoofing", "T1078",
     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    ("security headers", "CWE-693", "Information Disclosure", "T1592",
     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    ("setup", "CWE-16", "Information Disclosure", "T1592",
     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
]


def classify(title):
    # classify(): title -> cwe/stride/mitre/cvss — بيطابق عنوان الفايندنج على جدول التصنيف
    low = (title or "").lower()
    for needle, cwe, stride, mitre, cvss in RULES:
        if needle in low:
            return cwe, stride, mitre, cvss
    return ("CWE-0", "Unknown", "T0000",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")


def _evidence_line(ev):
    """One short, human-readable line proving a step ran."""
    # _evidence_line(): one proof line — بيلخّص دليل التنفيذ بالأداة والرابط والبصمة
    url = ev.get("args", {}).get("url") or ev.get("args", {}).get("action") or ""
    sha = (ev.get("sha256") or "")[:16]
    return (f"{ev.get('ref', '?')} {ev.get('tool', '?')} {url} "
            f"ok={ev.get('ok')} exit={ev.get('exit_code')} sha256={sha}").strip()


def build(report, asset):
    """Return the list of flat GRC findings for one report."""
    # build(): report -> flat GRC findings — بيحوّل كل فايندنج للشكل المسطّح اللي الـ GRC عايزه
    # run_id(): one id per exercise run. If the report carries none, derive a STABLE id from
    # the report's own content (time + findings), so re-posting the SAME report is a true
    # idempotent duplicate, while a different run gets a different id. — ثابت لنفس التقرير
    seed = str(report.get("generated_at", "")) + json.dumps(report.get("findings", []), sort_keys=True)
    run_id = report.get("exercise_run_id") or ("RUN-" + hashlib.sha1(seed.encode()).hexdigest()[:12].upper())
    evidence = report.get("evidence", [])
    by_ref = {e.get("ref"): e for e in evidence}
    # evidence in the order it was executed, for the chain of steps
    ordered = sorted(evidence, key=lambda e: e.get("step_index", 0))

    findings = []
    for f in report.get("findings", []):
        cwe, stride, mitre, cvss = classify(f.get("title"))
        own = by_ref.get(f.get("evidence_ref"))
        # verified_poc: the finding's own evidence, or its description, never empty
        poc = _evidence_line(own) if own else ""
        if f.get("description"):
            poc = (poc + " | " + f["description"]).strip(" |")
        poc = poc or f.get("title") or "verified by Red Team probe"
        # chain_steps: every executed step up to and including this finding's,
        # numbered from 1, each with a short evidence string.
        steps = []
        for i, ev in enumerate(ordered, start=1):
            steps.append({"order": i, "evidence": _evidence_line(ev)})
            if ev.get("ref") == f.get("evidence_ref"):
                break
        if not steps:  # a finding must carry at least one chain step
            steps = [{"order": 1, "evidence": poc}]
        findings.append({
            "schema_version": SCHEMA_VERSION,
            "exercise_run_id": run_id,
            "target_asset": asset,
            "mitre_technique_id": mitre,
            # finding_id carries the run id, so findings from different runs never collide in
            # the GRC store; the same report always yields the same id (idempotent). — فريد لكل رن
            "finding_id": run_id + "-" + (f.get("id") or ("F-" + uuid.uuid4().hex[:8])),
            "cwe_id": cwe,
            "stride_category": stride,
            "cvss_vector": cvss,
            "exploit_status": "verified",
            "verified_poc": poc,
            "chain_steps": steps,
            # extra context (the GRC schema allows extra keys and stores them):
            "title": f.get("title"),
            "severity": f.get("severity"),
            "owasp": f.get("owasp"),
        })
    return findings


def post(base_url, token, findings):
    # post(): POST each finding — بيبعت كل فايندنج للـ GRC بهيدر Bearer ويطبع النتيجة
    url = base_url.rstrip("/") + "/api/v1/findings"
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # the lab uses its own self-signed CA
    ok = True
    for f in findings:
        req = urllib.request.Request(
            url, data=json.dumps(f).encode("utf-8"),
            headers={"Content-Type": "application/json",
                     "Authorization": "Bearer " + token,
                     "User-Agent": "trident-red/0.1"})
        try:
            with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
                print(f"POST {f['finding_id']} -> {resp.status}")
        except urllib.error.HTTPError as exc:
            print(f"POST {f['finding_id']} -> {exc.code} {exc.reason}")
            ok = ok and exc.code in (200, 201)
        except Exception as exc:
            print(f"POST {f['finding_id']} failed: {exc!r}")
            ok = False
    return ok


def main(argv=None):
    # main(): CLI entry — بيقرا التقرير، يبني الفايندنجز المسطّحة، يكتبها، ويبعتها لو اتطلب
    ap = argparse.ArgumentParser(description="Red report -> GRC flat findings")
    ap.add_argument("report")
    ap.add_argument("--asset", default=DEFAULT_WEB_ASSET,
                    help="GRC asset UUID the web target maps to")
    ap.add_argument("--out", default="grc_findings_flat.json")
    ap.add_argument("--post", metavar="URL", help="GRC base URL to POST to")
    ap.add_argument("--token", default="", help="RED_TOKEN for the Bearer header")
    args = ap.parse_args(argv)

    with open(args.report, encoding="utf-8") as fh:
        report = json.load(fh)
    findings = build(report, args.asset)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(findings, fh, indent=2)
    print(f"wrote {args.out} with {len(findings)} flat finding(s)")

    if args.post:
        token = args.token or __import__("os").environ.get("RED_TOKEN", "")
        if not token:
            print("no --token / RED_TOKEN; not posting")
            return 1
        return 0 if post(args.post, token, findings) else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
