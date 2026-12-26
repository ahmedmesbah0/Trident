"""blue-soc only. The single process that holds the OPNsense credential. Executes approved containment requests.

It repeats every policy check, so a compromised console cannot make it act without a valid approver signature."""
import hmac, json, os, secrets, sys, time
sys.path.insert(0, "/opt/trident")
os.chdir("/opt/trident")
import dns_probe
import httpx
from blue import containment
from blue.drivers_live import OPNsenseBlock, client
from blue.profiles import lookup
from blue.store import Store

SECRET = os.environ["BLUE_SECRET"]
db = Store(os.environ["DATABASE_URL"])


def profile(asset):
    with httpx.Client(base_url=os.environ["GRC_URL"], headers={"Authorization": "Bearer " + os.environ["GRC_TOKEN"]},
                      trust_env=False, verify=os.environ["GRC_CA"]) as c:
        return lookup(asset, c)


def agent(target):
    """Independent sensor on the contained host. An unreachable or unsigned sensor is unknown, never 'blocked'."""
    key = hmac.digest(SECRET.encode(), target["device"].encode(), "sha256").hex()[:24].encode()
    nonce = secrets.token_hex(16)
    try:
        r = httpx.get(f"http://{target['ip']}:18050/probe", params={"nonce": nonce}, timeout=10, trust_env=False)
        body = r.raise_for_status().json()
        text = json.dumps([nonce, body["reachable"]]).encode()
        if hmac.compare_digest(hmac.digest(key, text, "sha256").hex(), body["mac"]) and type(body["reachable"]) is bool:
            return body["reachable"]
    except (httpx.HTTPError, KeyError, ValueError):
        pass
    return None


def probe(target):
    return lambda: (agent(target), dns_probe.ask("10.41.20.1"))


def step(states, act):
    with db.transaction():
        rows = [r for r in db.all(containment.KIND) if r["state"] in states]
    for row in rows:
        target = containment.inventory()[row["target"]]
        with client("OPN") as api:
            act(row, OPNsenseBlock(api, row["ip"]), probe(target))


if __name__ == "__main__":
    step(("applying", "active", "reconcile"), lambda row, driver, p: containment.recover(db, row, driver, p))
    print("ready", flush=True)
    while True:
        step(("approved",), lambda row, driver, p: containment.run(
            db, row, driver, p, profile, containment.inventory(), SECRET))
        time.sleep(2)
