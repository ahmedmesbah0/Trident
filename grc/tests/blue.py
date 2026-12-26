# Run with smoke.ps1 inside the already running Blue container.
import json
import ssl
import uuid
import httpx
from blue import profiles, incidents
from blue.store import Store

ctx = ssl.create_default_context(cadata=config["cert"])
url = "https://trident-grc-api:8443"
sample = profiles.assets
fixture = json.loads(open("tests/blue.json").read())
asset = fixture["profile"]["asset_id"]
path = "/api/v1/incidents"
finding_path = "/api/v1/findings"
incident = dict(fixture["incident"], incident_id=str(uuid.uuid4()), finding_id=None)
with httpx.Client(base_url=url, verify=ctx, trust_env=False) as client:
    assert client.get("/api/v1/assets/profile", params={"asset_id":asset}).status_code == 401
    client.headers["Authorization"] = "Bearer " + config["token"]
    results = [profiles.lookup(k, client) for k in sample]
    assert all(profiles.fresh(r) and r["profile"] == p and r["ms"] < 500 for r,p in zip(results,sample.values())), results
    print("PASS Blue profiles", len(results), "max ms", max(r["ms"] for r in results))
    assert client.post(finding_path,json=fixture["finding"]).status_code == 401
    assert client.post(path,json={}).status_code == 422
    for change in [dict(target_asset="unknown"),dict(mttd_sec=-1),dict(mttr_sec=99),dict(detected_at="bad")]:
        assert client.post(path,json=dict(incident,**change)).status_code == 422
    print("PASS service isolation, malformed events, unknown asset and timing validation")
    db = Store(":memory:")
    with db.transaction():
        assert incidents.accept(db,incident) == 201
        incidents.flush(db, client)
        item = db.get("outbox",incidents.key(incident))
        assert item["state"] == "delivered" and item["code"] == 201, item["state"]
    assert client.post(path,json=incident).status_code == 200
    assert client.post(path,json=dict(incident,residual_status="changed")).status_code == 409
    assert client.post(path,json=dict(incident,revision=3)).status_code == 201
    assert client.post(path,json=dict(incident,revision=2)).status_code == 409
    print("PASS Blue outbox, duplicate, conflict, new revision and stale revision")
