import json
import os
import uuid
from blue.ingest import enrich
from blue.incidents import accept
from blue.store import Store
from grc_delivery import deliver

fixture = json.loads(open("tests/blue.json").read())
asset = fixture["profile"]
os.environ["ASSET_MAP"] = json.dumps({asset["hostname"]: asset["asset_id"]})
event = dict(vendor="Linux", device=asset["hostname"], profile_stale=True)
enrich(event)
assert event["host_id"] == asset["asset_id"] and not event["profile_stale"]
print("PASS native Blue enrichment")
db = Store(os.environ["DATABASE_URL"])
incident = dict(fixture["incident"], finding_id=None, incident_id=str(uuid.uuid4()))
with db.transaction():
    assert accept(db, incident) == 201
deliver()
with db.transaction():
    assert db.all("outbox")[0]["state"] == "delivered"
print("PASS native grc_delivery with temporary synthetic outbox")
