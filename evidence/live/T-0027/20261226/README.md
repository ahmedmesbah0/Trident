# Attack, alert, approval, block, rollback, GRC

T-0023, T-0027 and T-0028. SRS M06-03, M07-01 to M07-04, M01-05. Script: `lab/ct/containment-e2e.sh`.

A synthetic user on LIN01 enters one wrong password, then six wrong passwords in a later minute. The script then acts as the analyst and as the approver in the SOC console.

| Step | First run 00:38 UTC | Second run 01:06 UTC |
|---|---|---|
| One wrong password | No alert | No alert |
| Six wrong passwords | Alert, score 0.96 | Alert, score 0.96 |
| Detection time | 1.3 s | 0.4 s |
| Containment time | 18.8 s | 19.4 s |
| Recovery time | 49.6 s | 50.2 s |
| Incident in GRC | `8bb68c79-3ff2-5320-9732-ea5467847682` | `ab905d61-4bc8-5f8f-955e-1a895608551b` |

During the block LIN01 could not reach the firewall and the control host still could. Both could after the rollback. A replayed approval was refused, the analyst could not approve, and OPNsense logged the refused traffic.

[run.txt](run.txt) is the output of the second run. [first-run.json](first-run.json) is the stored record of the first, without its signature.

**Limits.** Containment time includes a scripted approval, so it is not a human response time. Automatic blocking is off. Only OPNsense was used.
