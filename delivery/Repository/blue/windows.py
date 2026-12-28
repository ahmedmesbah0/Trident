def windows(d):
    # windows(): map an event-log code to a normalized event — بيترجم كود لوج الويندوز لحدث موحّد
    if d["channel"] not in ("Security", "Sysmon"):
        raise ValueError
    kind = {4624: "session", 4625: "failure", 1: "process", 13: "registry", 19: "wmi"}[
        int(d["code"])
    ]
    return dict(
        vendor="Windows",
        host_id=d["host"],
        timestamp_utc=d["time"],
        kind=kind,
        raw_log=str(d["code"]),
        outcome=kind,
        **{k: d.get(k) for k in ["user", "process", "parent", "src_ip", "record_id"]},
    )
