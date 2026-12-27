"""blue-soc only. The single process that holds the driver credentials. Starts playbooks and executes approved requests.

It repeats every policy check. A high-impact action needs a valid approver signature. An automatic block needs a rule
that still holds on the stored evidence, a tier 3 or 4 host on the list, and no pause."""
import hmac, json, os, secrets, socket, sys, threading, time
from contextlib import contextmanager
sys.path.insert(0, "/opt/trident")
os.chdir("/opt/trident")
import dns_probe
import httpx
from blue import containment
from blue.directory import Directory, may_log_on
from blue.drivers_live import ADDisableUser, NftIsolate, OPNsenseBlock, client
from blue.profiles import lookup
from blue.store import Store

SECRET = os.environ["BLUE_SECRET"]
db = Store(os.environ["DATABASE_URL"])


def profile(asset):
    # profile(): asset profile — بيجيب بيانات الأصل من خدمة الحوكمة
    with httpx.Client(base_url=os.environ["GRC_URL"], headers={"Authorization": "Bearer " + os.environ["GRC_TOKEN"]},
                      trust_env=False, verify=os.environ["GRC_CA"]) as c:
        return lookup(asset, c)


def agent(target):
    """Independent sensor on the contained host. An unreachable or unsigned sensor is unknown, never 'blocked'."""
    # agent(): sensor result — بيعتبر النتيجة مجهولة لو الحساس مش متاح أو التوقيع مش سليم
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


def path(address, port):
    """Can the SOC open this port? A refusal also proves the path. Used where the host itself is cut off from everything."""
    # path(): path check — بيراجع إمكانية الوصول للجهاز على المنفذ المحدد
    try:
        socket.create_connection((address, port), 3).close()
        return True
    except ConnectionRefusedError:
        return True
    except OSError:
        return False


@contextmanager
def tools(row, target):
    """The driver of one action, and its probe: (target, control)."""
    # tools(): action tools — بيختار أداة تنفيذ الإجراء وطريقة التحقق من نتيجته
    if row["action"] == "disable":
        control = "labuser20" if row["account"] != "labuser20" else "labuser19"
        yield ADDisableUser(Directory(), row["account"]), lambda: (may_log_on(row["account"], row["ip"]), may_log_on(control, row["ip"]))
    elif row["action"] == "isolate":
        grc = httpx.URL(os.environ["GRC_URL"])
        yield NftIsolate(row["device"], row["ip"]), lambda: (path(row["ip"], 18050), path(grc.host, grc.port or 443))
    else:
        with client("OPN") as api:
            yield OPNsenseBlock(api, row["ip"]), lambda: (agent(target), dns_probe.ask("10.41.20.1"))


def act(row, how):
    # act(): action dispatch — بيجهّز بيانات الهدف وبيربط الإجراء بأدواته
    target = containment.inventory()[row["target"]]
    try:
        with tools(row, target) as (driver, probe):
            how(row, driver, probe)
    except Exception as exc:  # no driver, no action. The row says so instead of waiting forever.
        print(row["id"], type(exc).__name__, exc, flush=True)
        with db.transaction():
            stored = db.get(containment.KIND, row["id"])
        if stored["state"] == "approved":
            containment.save(db, stored, state="failed", error=type(exc).__name__)


def approved(row, driver, probe):
    # approved(): approved action — بيمرّر طلب الاحتواء المعتمد للتنفيذ والتحقق
    containment.run(db, row, driver, probe, profile, containment.inventory(), SECRET)


def waiting(*states):
    # waiting(): state filter — بيرجّع طلبات الاحتواء اللي حالتها ضمن الحالات المطلوبة
    with db.transaction():
        return [r for r in db.all(containment.KIND) if r["state"] in states]


if __name__ == "__main__":
    for row in waiting("applying", "active", "reconcile"):
        act(row, lambda row, driver, probe: containment.recover(db, row, driver, probe))
    print("ready", flush=True)
    limits = json.loads(os.getenv("RULE_LIMITS") or "{}")
    admins = set(filter(None, os.getenv("ADMIN_AUIDS", "").split(",")))
    busy = {}  # one action at a time for each target, so two actions never disturb each other's probes
    while True:
        try:
            containment.plan(db, profile, containment.inventory(), limits, admins)
            for row in waiting("approved"):
                if row["target"] not in busy or not busy[row["target"]].is_alive():
                    busy[row["target"]] = threading.Thread(target=act, args=(row, approved))
                    busy[row["target"]].start()
        except Exception as exc:  # a locked database or a missing GRC must not stop the rollback of the others
            print("loop", type(exc).__name__, exc, flush=True)
        time.sleep(2)
