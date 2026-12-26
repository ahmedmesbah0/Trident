# Labelled runs collected on the live lab

T-0019, SRS M06-02 and M06-05. Blue self-tests on 2026-12-26, 03:35 to 05:12 UTC, with synthetic accounts and names. Not Red Team attacks.

The plan with every label and step was committed at 03:20 UTC (commit `7812bf4`), before the first run: [plan.json](../../../../lab/dataset/plan.json). How it works: [lab/dataset](../../../../lab/dataset/README.md).

One window is one feed in one UTC minute, with every record of that minute, background included.

| Platform | Class | Train | Validation | Held-out | Records |
|---|---|---|---|---|---|
| Windows, DC01 Security log | Harmless | 20 | 12 | 14 | 316 |
| | Harmful | 20 | 12 | 14 | 415 |
| Linux, LIN02 auditd | Harmless | 20 | 12 | 14 | 14,108 |
| | Harmful | 20 | 12 | 14 | 6,539 |
| Network, OPNsense | Harmless | 20 | 12 | 14 | 1,545 |
| | Harmful | 20 | 12 | 14 | 2,506 |
| Total | | 120 | 72 | 84 | 25,429 |

All 2,975 planned steps ran in their planned minute. All 276 windows were kept, no record was refused and the syslog collector dropped none. Each window with its split, label, numbers and rule hits is in [result.json](../../T-0020/20261226/result.json). The raw records stay on blue-soc in `/opt/trident/state/dataset.db`.

**What went wrong on the way.** The first Windows start failed on a clock error and sent all its logons at 03:32, outside any window. Only the Windows part was restarted, at 03:40. That burst also showed that the SOC fell minutes behind on busy feeds. The rule matching was made faster during the collection, with the same results. This does not touch the dataset, because windows use the time at the source.

**Limits.** One lab, one day, scripted activity. Harmless and harmful runs were written by the same people who wrote the rules. Browsing is represented by DNS queries only, because the lab has no Internet. The FortiGate is production and gives no data here. The Windows collector leaves out machine and service sessions, so quiet minutes do not appear.
