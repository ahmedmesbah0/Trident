# Seven attacks, playbooks and automatic blocks on the live lab

Blue self-tests, not Red team attacks. All users and names are synthetic. Times are UTC, 2026-12-26 20:31 to 22:19.
Each run starts with a harmless look-alike that must stay quiet. Command: `bash lab/ct/playbook-e2e.sh NAME release`. Lines from the shell start-up of the server were left out of the files.

| Run | Path | Technique | Action |
|---|---|---|---|
| [tunnel.txt](tunnel.txt) | LIN01 to the lab DNS | T1071.004 | **Automatic** block on OPNsense, ended by its time limit |
| [sudoers.txt](sudoers.txt) | LIN02 | T1548.003 | **Automatic** block, isolation with nftables after approval |
| [cron.txt](cron.txt) | LIN02 | T1053.003 | Block and isolation, both after approval, because this rule had a precision of 0.81 |
| [spray.txt](spray.txt) | WS01 to DC01 | T1110.003 | labuser16 disabled in Active Directory after approval |
| [kerberoast.txt](kerberoast.txt) | WS01 to DC01 | T1558.003 | labuser07 disabled after approval |
| [arp.txt](arp.txt) | LIN01 against LIN02 | T1557.002 | Alert only |
| [lateral.txt](lateral.txt) | WS01 to LIN02 to LIN01 | T1021 | Alert only |
| [protected.txt](protected.txt) | Request to block DC01 | | Refused by policy, no driver call |

An action counts as proven when the probes on the target fail and the control still works. LIN01, LIN02 and WS01 also wrote their own view, at the end of each file.
In spray.txt and kerberoast.txt that is a real log-on every two seconds: 0 is a success, 1331 means that the account is disabled.

Found on the way: a first version of that check reused an open SMB session and saw no change while the account was disabled.
So disabling an account stops new log-ons and leaves open sessions alone. A real incident also needs the host isolated or the session closed.
