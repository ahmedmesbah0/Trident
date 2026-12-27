# Proxmox rehearsal · 2026-12-27

[Reproduction steps](../../demo/README.md) · [Scope and limits](../../docs/DEFENSE_AR.md)

Authenticated Blue telemetry and the GRC console returned HTTP 200. GRC health reported ready. The Blue delivery timer was active.

| Check | Observed |
|---|---|
| Blue profile lookup, before and after the import | 32.014 ms and 35.763 ms |
| CT 4120 recorded report | One converted web finding |
| CT 4114 HTTPS importer | 201 for the paired fixture and 201 for F-001 |
| Blue correlation | Host, run and chain evidence matched the paired fixture |
| CT 4110 outbox | 201 delivered, 200 on replay |
| Temporary PostgreSQL receipt totals | RED 2, BLUE 1 |
| Isolated GRC checks | 125 passed |
| Offline suites on CT 4110 | 93 Blue, 68 GRC and 5 adapter tests passed |

The direct connection from CT 4120 to the temporary port timed out. The recorded export crossed the Proxmox management channel. No live attack, persistent demo data, Docker run or external AI request was needed for this rehearsal.

## Repeat run with database correlation

The two profile lookups took 36.007 ms and 31.586 ms. Both findings returned 201.
The incident returned 201, then 200 on duplicate submission. PostgreSQL held two
Red receipts and one Blue receipt. Exactly one pair matched on finding ID, exercise
run, asset and technique. The match was the shared fixture, separate from F-001.
After cleanup there were zero demo databases and both web services remained active.
