# AD domain, audit policy and Sysmon

T-0010, SRS M05-02 and M01-01. Blue self-test on 2026-12-26 with synthetic accounts only.

DC01 (Windows Server 2022 Core) is the domain controller of `trident.lab`. WS01 (Windows 10 Pro) is a member and takes its time from DC01. [state.txt](state.txt) shows 20 users in `Lab-TestUsers`, one SPN account, the audit policy set by GPO and Sysmon 15.31.

[events.json](events.json) holds one record each for 4624, 4625, 4769, 4688 and Sysmon 1, read from the Windows event logs by the collector. `labuser03` started a program on WS01 and asked for a ticket for the SPN account (`lab/win/activity.ps1`).

**Limits.** Both systems are installed with Microsoft's public client setup keys and are not activated. The right to disable users has not been delegated to a service account yet (T-0025).
