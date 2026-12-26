# Correlation rules on live events

T-0018, SRS M06-01. Blue self-tests on 2026-12-26 with synthetic accounts, not Red Team attacks. [cases.json](cases.json) holds the three cases with their evidence.

| Rule | Attack | Result | Look-alike | Result |
|---|---|---|---|---|
| R-WIN-1 T1110.003 | One wrong password for six users from WS01, then a correct logon | One case, 7 events, tier 1 | Two users mistype once, then log on | No case |
| R-LIN-1 T1053.003 | Cron file written through sudo, then another root command | One case, 3 events, tier 3 | The same user reads the files and runs root commands | No case |
| R-LIN-2 T1548.003 | New file in `/etc/sudoers.d` | One case, 1 event, tier 3 | Same as above | No case |
| R-NET-1 T1071.004 | Not run | | | |

Scripts: `lab/win/spray.ps1`, `lab/win/benign.ps1`, `lab/lin02/scenario.sh`. The limits are 5 users for R-WIN-1, and 20 queries with entropy above 3.5 for R-NET-1.

An earlier R-LIN-1 case is not used here, because it joined two test runs seven minutes apart.

**Limits.** R-LIN-2 has a second half, root commands by users outside an admin list. That list is not set in the lab, so only sudoers changes were tested. R-NET-1 needs DNS logs from the FortiGate. That is a production firewall, so no test traffic is sent through it. The limits are chosen by hand, not learned from labelled data. The behaviour model also opened its own alert for the spray.
