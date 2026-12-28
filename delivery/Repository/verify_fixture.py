"""Offline checks for the delivery folder. No service credentials required."""
import json
import sys
from pathlib import Path
from jsonschema import validate

root = Path(__file__).resolve().parent
sys.path.insert(0, str(root / "grc"))
import domain
import sarif
from blue import events, findings, incidents
from blue.store import Store


def load(path):
    # load(): read local evidence — بيقرا ملف الدليل من النسخة المسلمة
    return json.loads(path.read_text(encoding="utf-8"))


art = root.parent / "Artifacts"
contracts = root.parent / "Contracts"
fixture = load(root / "tests/blue.json")
for name in ("profile", "incident", "finding"):
    validate(load(art / (name + ".json")), load(contracts / (name + ".json")))
print("PASS profile, finding and incident schemas")
finding = load(art / "finding.json")
incident = load(art / "incident.json")
assert sarif.convert(load(art / "paired.sarif")) == [finding]
print("PASS SARIF import matches the paired finding")
db = Store(":memory:")
with db.transaction():
    for event in fixture["events"]:
        events.ingest(db, event)
    assert findings.receive(db, finding) == 201
    assert incidents.links(db, incident)
    assert incidents.accept(db, incident) == 201
    assert incidents.accept(db, incident) == 200
    assert len(db.all("outbox")) == 1
print("PASS evidence linked, single outbox item after replay")
assert domain.aar_draft(incident, finding) == load(art / "AAR.json")
assert [domain.validate_bia(240, 180, restart, point, 30)
        for restart, point in [(60, 30), (66, 30), (60, 31)]] == load(art / "BIA.json")
print("PASS after-action draft and three independent recovery checks")
