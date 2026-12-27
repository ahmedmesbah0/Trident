"""Synthetic peer exchange only. No scanner, executor or external provider."""
import json
import os
import ssl
import sys
from pathlib import Path
from urllib.request import Request, urlopen

base = os.getenv("DEMO_URL", "https://10.41.20.30:8444")
if base not in ("https://10.41.20.30:8444", "http://grc:8000"):
    raise ValueError("Unexpected demo destination")
fixture = json.loads(Path("tests/blue.json").read_text())
ca = os.getenv("DEMO_CA")


def red():
    # red(): replay recorded findings — بيحوّل التقرير المحفوظ ويبعت النتائج لسجل التجربة
    if "--import" in sys.argv:
        submit(json.load(sys.stdin))
        return
    from red.grc_adapter import build, DEFAULT_WEB_ASSET

    report = json.loads(Path("evidence/red-sample/report.json").read_text())
    report["exercise_run_id"] = "recorded-web-demo"
    findings = build(report, DEFAULT_WEB_ASSET)
    if not findings:
        raise ValueError("Empty Red sample")
    print("Red adapter findings:", len(findings), file=sys.stderr)
    if "--export" in sys.argv:
        json.dump(findings, sys.stdout)
        return
    if "--offline" in sys.argv:
        from jsonschema import validate
        schema = json.loads(Path("grc/contracts/finding.json").read_text())
        for item in findings:
            validate(item, schema)
        return
    submit(findings)


def submit(findings):
    # submit(): receipt check — بيبعت العينة المشتركة ونتائج التقرير وبيراجع رد الخدمة
    context = ssl.create_default_context(cafile=ca) if ca else None
    for item in [fixture["finding"], *findings]:
        req = Request(base + "/api/v1/findings", json.dumps(item).encode(),
                      {"Content-Type": "application/json", "Authorization": "Bearer " + os.environ["RED_TOKEN"]})
        with urlopen(req, context=context, timeout=10) as response:
            if response.status not in (200, 201):
                raise RuntimeError(response.status)
            print("API-03", item["finding_id"], response.status)


def blue():
    # blue(): link evidence and send incident — بيربط الحادثة بأحداث التجربة ويبعتها من طابور بلو
    import httpx
    from blue import events, findings, incidents, profiles
    from blue.store import Store

    db = Store(":memory:")
    headers = {"Authorization": "Bearer " + os.environ["BLUE_TOKEN"]}
    with httpx.Client(base_url=base, headers=headers, verify=ssl.create_default_context(cafile=ca) if ca else True,
                      trust_env=False) as client, db.transaction():
        incident = fixture["incident"]
        profile = profiles.lookup(incident["target_asset"], client)
        if not profiles.fresh(profile):
            raise RuntimeError(profile.get("error", "Stale profile"))
        print("API-01 profile", profile["ms"], "ms")
        if "--profile" in sys.argv:
            return
        for event in fixture["events"]:
            events.ingest(db, event)
        if findings.receive(db, fixture["finding"]) != 201 or not incidents.links(db, incident):
            raise RuntimeError("Unlinked fixture evidence")
        print("API-02 matched host, run and evidence")
        if incidents.accept(db, incident) != 201:
            raise RuntimeError("Invalid incident")
        incidents.flush(db, client)
        row = db.get("outbox", incidents.key(incident))
        if row["state"] != "delivered":
            raise RuntimeError(row.get("code"))
        print("API-04", row["state"], row["code"])
        if client.post("/api/v1/incidents", json=incident).status_code != 200:
            raise RuntimeError("Duplicate was not acknowledged")
        print("API-04 duplicate 200")


if __name__ == "__main__":
    {"red": red, "blue": blue}[sys.argv[1]]()
