import shlex


def perimeter(line):
    # perimeter(): parse a key=value firewall/router line — بيفك سطر لوج الجدار الناري ويطلع حدث
    # Shared key=value fixture export, keeping device time and offset.
    d = dict(pair.split("=", 1) for pair in shlex.split(line))
    if d["vendor"] not in ("FortiGate", "Cisco") or not d["device"]:
        raise ValueError
    return dict(d, raw_log=line, host_id=d["asset"], timestamp_utc=d["time"])
