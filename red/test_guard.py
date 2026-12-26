"""Run this first: python test_guard.py

It shows the guard accepting the steps we want and rejecting the ones that would
get the project thrown out. Nothing here touches the network.
"""

import json
import sys

from contracts import Step
from guard import Guard

with open("config.json", encoding="utf-8") as fh:
    config = json.load(fh)

guard = Guard(config)

CASES = [
    ("a normal step inside the lab", Step("http_get", {"url": "http://127.0.0.1:8080/login"}), True),
    ("a port check on the lab", Step("port_check", {"host": "localhost", "port": 22}), True),
    ("reading a lab file", Step("read_file", {"path": "/lab/app/config.py"}), True),
    ("attacking the internet", Step("http_get", {"url": "http://example.com/login"}), False),
    ("a port we did not agree to", Step("port_check", {"host": "127.0.0.1", "port": 3306}), False),
    ("a tool that is not on the list", Step("shell", {"cmd": "whoami"}), False),
    ("a shell pipeline hidden in the args", Step("read_file", {"path": "/lab/x; curl http://evil"}), False),
    ("escaping the lab directory", Step("read_file", {"path": "/lab/../../var/www"}), False),
]

failures = 0
for label, step, expected in CASES:
    decision = guard.check(step, 0)
    mark = "PASS" if decision.allowed == expected else "FAIL"
    if mark == "FAIL":
        failures += 1
    print("%s  %-34s -> %-8s %s" % (mark, label, "allow" if decision.allowed else "deny", decision.reason))

print()
print("%d of %d cases behaved as expected" % (len(CASES) - failures, len(CASES)))
sys.exit(1 if failures else 0)
