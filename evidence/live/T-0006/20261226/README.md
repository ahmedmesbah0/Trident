# FortiGate logs on blue-soc

T-0006 and T-0013, SRS M05-01. Checked on the live system on 2026-12-26.

The FortiGate is a production firewall on another system. None of its log lines, serial number or settings are published here. In the screenshots its rows and its total traffic counters are hidden. Only the number of stored lab events is visible. The events can be shown live on the SOC console.

- Path: FortiGate, then the OPNsense WAN port 514, then blue-soc UDP 5514 (`trident-syslog`).
- The collector keeps an event only if it touches a lab address. Everything else is dropped in memory.
- `blue/perimeter_live.py` keeps a fixed list of fields. Serial number, device name, policy, session, MAC, interface and message are dropped before storage.
- Events stored before this rule were rewritten with the same list. A search of the database file then found no serial number.
- A line that cannot be read is kept only as a hash and a reason.
- The external AI is refused for any alert with FortiGate evidence, including mixed alerts and counts.
- The project only receives logs from this device. It holds no FortiGate credential and makes no change to it.

Tests: `test_real_device_lines` and `test_production_firewall_stays_local`. Their FortiGate lines are synthetic.
