# T-0012 / T-0015 ? M05-03, M05-04, M01-06

User-supplied Proxmox transcript, Dec 18. Times are journal times as shown, timezone unverified.

At 19:16:25 SQLite could not open its database and the API returned 500. The service restarted at 19:16:29 and listened on HTTPS at 19:16:31. Four POSTs from 10.41.20.41 received 201 at 19:16:35. After a collector restart, LIN01 logged a PAM su open and close for nobody at 19:16:45 and two more POSTs received 201 at 19:16:46. The separate pam_systemd invalid user-early class warning remains unresolved.

Collector receipts matched against the session-only output of check.py

| Receipt ID | In LIN01 session query |
|---|---|
| 39d9197e-e319-591e-8d65-36e6416a9e38 | yes |
| 39f9676f-b7bc-5aa2-be53-5c74ee371969 | no |
| f740485e-38df-5721-9157-2afe5bd5b744 | yes |
| e995a4d8-ce30-5b4f-8e16-12b87357ea65 | no |
| 5fe7e03e-88aa-5973-a1c1-29b36bb68813 | yes |
| 05b7a50f-ff0e-5b26-9821-744e910236db | no |

Commands used for evidence

```bash
pct exec 4113 -- journalctl -u trident-auth -n 25 --no-pager
pct exec 4110 -- journalctl -u trident-ingest -n 25 --no-pager
pct exec 4113 -- journalctl -t su -n 10 --no-pager
pct exec 4110 -- bash -ec 'cd /opt/trident; set -a; source config.env; set +a; PYTHONPATH=$PWD/libs runuser -u trident -- runtime/bin/python3 check.py'
```

Only session-open IDs were queried. The user subsequently ran the before/after check in lab/ct/deploy.sh with check.py as trident. The supplied output was

```text
nobody
PASS: new LIN01 session stored and feed visible ['775399ae-8213-5895-b883-76da7cb6f1db']
```

This establishes a new session in SQLite and the LIN01 feed label in the authenticated telemetry HTML. It does not establish the specific ID was rendered, an alert or full lab acceptance.

## T-0012 / M01-06 follow-up

The user confirmed dashboard access after the laptop port fix and analyst login instructions. This is a user confirmation, without a screenshot or an independent network exposure test.
