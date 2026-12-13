def linux(records):
    # Audit fragments share one host and serial in an exported batch.
    groups = {}
    for r in records:
        if r["source"] not in ["auth", "syslog", "audit"]:
            raise ValueError
        groups.setdefault((r["host_id"], r["record_id"]), {}).update(r)
    return [dict(d, vendor="Linux") for d in groups.values()]
