# Scenario S1, DNS tunnel

T-0030, SRS M05-01, M06-01, M07-01 and M07-04. A Blue self-test on 2026-12-26 at 05:29 UTC, not a Red Team attack. Script: `bash lab/ct/containment-e2e.sh tunnel`.

LIN01 first asks the lab resolver on OPNsense for 36 ordinary names. In the next minute it asks for 30 random names under one parent, one per second. The script then acts as the analyst and as the approver in the SOC console. During all of this LIN01 keeps asking for one ordinary name.

| Step | Result |
|---|---|
| 36 ordinary names | No alert |
| 30 random names under one parent | R-NET-1 alert, T1071.004, 21 records, tier 3 |
| Block before the case is taken, approval by the analyst, reused approval | All refused |
| Block of LIN01 on OPNsense, 30 s limit | Read back from the firewall. LIN01 lost the path, the control host kept it |
| LIN01 asking for a name | 4 answered, 17 without answer from 05:30:44 UTC, answered again from 05:31:18 UTC |
| Rollback | Both hosts reach the firewall again |
| GRC | Both revisions stored, contained and restored |

| Measure | Time |
|---|---|
| Detection | 20.4 s |
| Containment | 24.6 s |
| Recovery | 55.4 s |

The rule needs 20 random names, so detection cannot be faster than about 20 s at one name per second.

- [run.txt](run.txt) is the output of the script.
- [dns.json](../../T-0018/20261226/dns.json) is the stored case with its records, the containment without its signature, and the delivery state.
- [grc-receipts.json](grc-receipts.json) is what GRC stored for incident `6945f86d-26f2-531b-93ac-de735296a7e3`.

An earlier run at 05:17 UTC was cut off by a time limit on the laptop after the attack and finished with the `console` option. It passed too, and its incident `ddd1ff91-17df-5431-a306-98b630b52b2e` is also in GRC.

**Limits.** The task asks for LIN02 as the source, a DNS server run by the Red Team, records from two firewalls and automatic blocking. Here the source is LIN01, the resolver is the lab firewall, both records come from OPNsense and a person approves the block. That approval is scripted, so the containment time is not a human response time. The FortiGate is a production firewall, so no test traffic goes through it.
