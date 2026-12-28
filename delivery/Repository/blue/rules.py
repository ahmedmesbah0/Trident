# القواعد الثابتة للكشف: كل قاعدة بتدوّر على نمط زمني في نافذة قصيرة (سبراي، نفق DNS، حركة جانبية... إلخ).
from collections import defaultdict

from .events import entropy, instant


# بيطابق الأحداث اللي بينها أقل من 60 ثانية عشان يمسك النمط المتتابع.
def match(seq):
    # match(): detect two close events and match the attack pattern — بيدور على حدثين قريبين من بعض ويطابق نمط الهجوم
    for j, end in enumerate(seq):
        for start in seq[:j]:
            if (
                not 0
                < (
                    instant(end["timestamp_utc"]) - instant(start["timestamp_utc"])
                ).total_seconds()
                <= 60
            ):
                continue
            if start["host_id"] != end["host_id"] or start.get("src_ip") != end.get(
                "src_ip"
            ):
                continue
            if (
                start["vendor"] == end["vendor"] == "Linux"
                and start.get("process") == "scheduler"
                and end.get("process") == "test-job"
                and start.get("user") == end.get("user")
            ):
                return "LIN-01", "T1053"
            if (
                start["vendor"] == end["vendor"] == "Windows"
                and start.get("kind") == "failure"
                and end.get("kind") == "session"
                and start.get("user")
                and start["user"] == end.get("user")
                and sum(
                    e.get("kind") == "failure"
                    and e.get("user") == end["user"]
                    and e["host_id"] == end["host_id"]
                    and e.get("src_ip") == end.get("src_ip")
                    and 0
                    < (
                        instant(end["timestamp_utc"]) - instant(e["timestamp_utc"])
                    ).total_seconds()
                    <= 60
                    for e in seq[:j]
                )
                >= 3
            ):
                return "WIN-01", "T1110.003"
            if (
                start["vendor"] == "FortiGate"
                and end["vendor"] == "Cisco"
                and start.get("src_ip")
                and entropy(start.get("dns", "")) > 3
                and end.get("kind") == "connection"
            ):
                return "NET-01", "T1071.004"
    return None


def windows(events):
    # windows(): group events by host+ip and yield 60s windows — بيجمع الأحداث حسب الجهاز والـ IP ويطلع نوافذ الدقيقة
    groups = defaultdict(list)
    for e in events:
        groups[e["host_id"], e.get("src_ip")].append(e)
    for group in groups.values():
        group.sort(key=lambda e: instant(e["timestamp_utc"]))
        for j, end in enumerate(group):
            yield [
                e
                for e in group[: j + 1]
                if (
                    instant(end["timestamp_utc"]) - instant(e["timestamp_utc"])
                ).total_seconds()
                <= 60
            ]
