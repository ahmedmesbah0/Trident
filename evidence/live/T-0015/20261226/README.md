# Host collectors

T-0015, SRS M05-02 to M05-04. [events.json](events.json) holds one stored event from each of DC01, WS01, LIN01 and LIN02. All four carry the asset ID and tier from GRC. The [data sources page](../../../screens/blue-sources.png) lists them.

| Host | Events | Median time from event to SOC | 95th percentile |
|---|---|---|---|
| DC01 | 124 | 8.9 s | 11.8 s |
| WS01 | 293 | 13.7 s | 28.6 s |
| LIN02 | 322 | 4.6 s | 7.9 s |

Two minutes in which the WS01 collector was stopped for a measurement are left out.

The Windows collector (`lab/win/collector.ps1`) reads every 10 seconds and keeps a bookmark per log, so a restart loses nothing. It leaves out machine accounts and its own upload traffic.

[wmi.json](wmi.json) holds Sysmon events 19, 20 and 21 from a harmless WMI subscription that was removed at once (`lab/win/wmi.ps1`).

**First version failed.** PowerShell 5.1 wrote empty fields as `{}` and the SOC refused 64 DC01 records. They are still in quarantine. The collector was fixed and no DC01 record has been refused since.
