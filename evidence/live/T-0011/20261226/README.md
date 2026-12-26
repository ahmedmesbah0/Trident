# auditd rules on LIN02

T-0011, SRS M05-03. [auditd.txt](auditd.txt) shows the loaded rules and the `ausearch` hits after `labuser01` wrote a test file to `/etc/cron.d`, `/etc/systemd/system` and `/etc/sudoers.d` through sudo. The files held a comment only and were removed. [systemd.json](systemd.json) is the stored event for the unit file.

[outbound.json](outbound.json) is the stored event for an outbound connection by the same user to a documentation address, with address and port taken from the audit record.

**Limits.** LIN01 is an unprivileged container and cannot run auditd, so these rules exist on LIN02 only. `svc-blue` for the nftables driver is not set up (T-0026).
