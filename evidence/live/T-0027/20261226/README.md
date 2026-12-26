# Attack, alert, approval, block, rollback, GRC

T-0023, T-0027 and T-0028. SRS M06-03, M07-01 to M07-04, M01-05. Script: `lab/ct/containment-e2e.sh`.

A synthetic user on LIN01 enters one wrong password, then six wrong passwords in a later minute. The script then acts as the analyst and as the approver in the SOC console.

| Step | Run 00:38 UTC | Run 01:06 UTC | Run 01:55 UTC | Run 02:38 UTC | Last run 05:32 UTC |
|---|---|---|---|---|---|
| One wrong password | No alert | No alert | No alert | No alert | No alert |
| Six wrong passwords | Alert, score 0.96 | Alert, score 0.96 | Alert, score 0.96 | Alert, score 0.96 | Alert, score 0.96 |
| Detection time | 1.3 s | 0.4 s | 1.6 s | 2.2 s | 1.2 s |
| Containment time | 18.8 s | 19.4 s | 18.1 s | 17.0 s | 19.1 s |
| Recovery time | 49.6 s | 50.2 s | 48.9 s | 47.9 s | 49.9 s |
| Incident in GRC | `8bb68c79-3ff2-5320-9732-ea5467847682` | `ab905d61-4bc8-5f8f-955e-1a895608551b` | `c38cfcfb-8c08-5b3f-8ac3-1b133878b363` | `0cb8f37e-4ae5-5e66-a89e-cb6e7151ceff` | `b35bd0ac-9909-5353-bd72-91747f5ec5d8` |

During the block LIN01 could not reach the firewall and the control host still could. Both could after the rollback. A replayed approval was refused, the analyst could not approve, and OPNsense logged the refused traffic.

[run.txt](run.txt) is the output of the last run. The last run used the code after the rule matching and DNS changes. One more run at 02:35 was cut off by a time limit on the laptop. Its block was still removed on time, and it left an extra incident in GRC. [first-run.json](first-run.json) is the stored record of the first, without its signature.

## Protected target

After the password spray on DC01 the analyst took the case and asked for a block. Policy refused it as "Protected or outside lab". No approval was created and no driver ran. [protected.txt](protected.txt) is the output of `lab/ct/protected-e2e.py` and [protected.json](protected.json) is the stored request.

**Limits.** Containment time includes a scripted approval, so it is not a human response time. Automatic blocking is off. Only OPNsense was used.
