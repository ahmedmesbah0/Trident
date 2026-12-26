# Collector overhead on WS01

T-0034, SRS M05-02. `lab/win/overhead.ps1`, 2026-12-26. WS01 has 4 cores and 3 GB. The workload is one new process and one small file per second, 50 samples per phase.

| Run | Whole machine without | Whole machine with | Sysmon and collector only |
|---|---|---|---|
| 1 | mean 2.6 %, median 2.6 % | mean 15.7 %, median 6.7 % | 4.3 CPU seconds, 93 MB |
| 2, collector phase only | not run | mean 32.2 %, median 29.4 % | 2.8 CPU seconds, 88 MB |
| 3, two minutes of settling | mean 29.5 %, median 28.5 % | mean 32.6 %, median 33.3 % | 7.0 CPU seconds, 96 MB |

Fifty seconds on four cores are 200 CPU seconds, so Sysmon and the collector used about 1.4 to 3.5 % of the machine. Free memory fell by 160 to 190 MB.

**Limits.** The whole-machine figures are not a clean comparison. Windows had just been installed and ran its own work. In run 3 `CompatTelRunner` alone used 47.7 CPU seconds. The own-process figure leaves out what the kernel and the event log service do for Sysmon. LIN01 was not measured.
