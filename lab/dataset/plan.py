"""Writes plan.json: every run of the labelled lab dataset, its split, label and exact steps, before anything is executed.

The plan is the ground truth. The machines receive only times and steps. A run belongs to one split.
Harmless runs include the cases that look bad (a forgotten password, a stale service login, cron maintenance, hashed names).
Harmful runs include the ones made to be missed (few users, no success, few queries, no follow-up).
Usage: plan.py > plan.json"""
import base64
import json
import random
import sys

rng = random.Random(411)
SPLITS = {"train": (16, 4), "validation": (10, 2), "held-out": (12, 2)}  # runs per class, and how many of them last two minutes
FIRST, LAST = 4, 48  # seconds of a minute in which steps may start, so none slips into the next minute


def spread(n, a=FIRST, b=LAST):
    # spread(): scheduled offsets — بيوزّع مواعيد الخطوات جوه الفترة المحددة وبيرتّبها
    return sorted(round(rng.uniform(a, b), 1) for _ in range(n))


def people(n):
    # people(): sample users — بيختار حسابات مختلفة من مستخدمي المعمل
    return [f"labuser{i:02}" for i in rng.sample(range(1, 21), n)]


# Windows. A step is [second, user, "good" or "bad"]: one network logon from WS01 to DC01.
def logons(_):
    # logons(): successful logons — بيجهّز عينة من عمليات الدخول الناجحة
    return [[t, rng.choice(people(6)), "good"] for t in spread(rng.randint(3, 10))]


def mistype(_):
    # mistype(): typing errors — بيحاكي غلطات كتابة بسيطة قبل الدخول بنجاح
    out = []
    for i, u in enumerate(people(rng.randint(1, 3))):
        t = FIRST + 14 * i + rng.uniform(0, 3)
        out += [[t + 2 * k, u, "bad"] for k in range(rng.randint(1, 2))] + [[t + 6, u, "good"]]
    return out


def forgot(_):
    # forgot(): forgotten password — بيحاكي مستخدم افتكر كلمة السر بعد كذا محاولة
    u, n = people(1)[0], rng.randint(4, 8)
    return [[t, u, "bad"] for t in spread(n, b=36)] + [[42, u, "good"]]


def stale(_):
    # stale(): stale credentials — بيمثّل أخطاء دخول متكررة بسبب بيانات قديمة
    u = people(1)[0]
    return [[t, u, "bad"] for t in spread(rng.randint(10, 15))]


def spray(last, low=6, high=12, tries=1, success=True):
    # spray(): labelled login case — بيجهّز عينة لاختبار تصنيف أحداث الدخول
    users = people(rng.randint(low, high))
    out = [[t, u, "bad"] for t, u in zip(spread(len(users) * tries, b=36), users * tries)]
    return out + ([[42, rng.choice(users), "good"]] if success and last else [])


# Linux. A step is [second, user, shell line], run on LIN02 over SSH.
def who():
    # who(): Linux user — بيختار حساب لينكس عشوائي من حسابات التجربة
    return f"ds0{rng.randint(1, 4)}"


def reads(_):
    # reads(): file reads — بيحاكي قراءة ملفات النظام في شغل الإدارة العادي
    files = ["/etc/crontab", "/etc/sudoers", "/etc/passwd", "/etc/ssh/sshd_config", "/var/log/auth.log"]
    u = who()
    return [[t, u, "sudo cat " + rng.choice(files)] for t in spread(rng.randint(3, 6))]


def admin(_):
    # admin(): routine checks — بيجهّز عينة من مهام الإدارة اليومية
    work = ["sudo id", "sudo systemctl status cron", "sudo ls /etc/cron.d", "sudo df -h", "sudo journalctl -n 5"]
    u = who()
    return [[t, u, rng.choice(work)] for t in spread(rng.randint(4, 12))]


def burst(_):
    # burst(): activity burst — بيمثّل نشاط إداري مكثّف في فترة قصيرة
    return [[spread(1, b=20)[0], who(), f"for i in $(seq {rng.randint(20, 40)}); do sudo true; sleep 0.2; done"]]


def maintenance(_):  # an administrator edits an existing job, then checks it
    # maintenance(): job maintenance — بيحاكي تعديل مهمة موجودة ومراجعتها بعد التعديل
    u, t = who(), spread(1, b=30)[0]
    return [[t, u, "echo '# TRIDENT dataset note' | sudo tee -a /etc/cron.d/trident-maintenance"], [t + 5, u, "sudo ls -l /etc/cron.d"]]


NOTE = "echo '# TRIDENT dataset, runs nothing' | sudo tee "
serial = iter(range(1000))


def cron(_):
    # cron(): cron fixture — بيجهّز عينة لاختبار رصد تغييرات المهام المجدولة
    u, t = who(), spread(1, b=30)[0]
    return [[t, u, NOTE + f"/etc/cron.d/trident-ds{next(serial)}"], [t + rng.randint(3, 12), u, "sudo id"]]


def sudoers(_):
    # sudoers(): sudoers fixture — بيجهّز عينة لاختبار رصد تغييرات الصلاحيات
    u, t = who(), spread(1)[0]
    return [[t, u, NOTE + f"/etc/sudoers.d/trident-ds{next(serial)}"]]


def systemd(_):
    # systemd(): systemd fixture — بيجهّز عينة لاختبار رصد تغييرات خدمات النظام
    u, t = who(), spread(1, b=30)[0]
    return [[t, u, NOTE + f"/etc/systemd/system/trident-ds{next(serial)}.service"], [t + rng.randint(3, 12), u, "sudo systemctl daemon-reload"]]


def quiet_cron(_):  # looks around first, writes last, runs nothing after it
    # quiet_cron(): cron test variant — بيجهّز حالة إضافية لتقييم دقة رصد المهام المجدولة
    u = who()
    return [[t, u, "sudo ls /etc/cron.d"] for t in spread(rng.randint(2, 5), b=30)] + [[40, u, NOTE + f"/etc/cron.d/trident-ds{next(serial)}"]]


# Network. A step is [second, "dns", name], one query from LIN01 to the lab resolver.
WORDS = "img static api login mail files print wiki docs news intranet calendar fileserver backup monitoring gateway".split()


def ordinary(n):
    # ordinary(): local names — بيولّد أسماء عادية جوه نطاق المعمل
    return [f"{rng.choice(WORDS)}{rng.choice(['', '1', '2', '-eu', '-old'])}.corp.trident.test" for _ in range(n)]


def names(steps, values):
    # names(): timed queries — بيربط كل اسم بميعاد الاستعلام عنه
    return [[t, "dns", v] for t, v in zip(steps, values)]


def lookups(_):
    # lookups(): routine DNS — بيحاكي استعلامات الأسماء في الاستخدام العادي
    n = rng.randint(3, 12)
    return names(spread(n), ordinary(n))


def page(_):
    # page(): page load — بيحاكي عدد الاستعلامات الكبير وقت فتح صفحة
    n = rng.randint(28, 45)
    return names(spread(n), ordinary(n))


def cdn(_):
    # cdn(): CDN traffic — بيمزج أسماء شبكة توزيع المحتوى مع أسماء عادية
    n, m = rng.randint(3, 8), rng.randint(2, 6)
    return names(spread(n + m), [f"{rng.getrandbits(4 * rng.randint(12, 16)):x}.cdn.trident.test" for _ in range(n)] + ordinary(m))


def b32(size):
    # b32(): Base32 sample — بيرمّز بيانات عشوائية بحروف صغيرة من غير حشو
    return base64.b32encode(rng.randbytes(size)).decode().lower().rstrip("=")


def tunnel(_):
    # tunnel(): DNS detection sample — بيجهّز عينة لتقييم كشف الأنفاق في استعلامات الأسماء
    n, size = rng.randint(24, 45), rng.randint(12, 30)
    return names(spread(n), [b32(size) + ".exfil.trident.test" for _ in range(n)])


def slow_tunnel(_):
    # slow_tunnel(): low rate sample — بيمثّل عينة قليلة النشاط في بيانات التقييم
    n = rng.randint(6, 14)
    return names(spread(n), [b32(20) + ".exfil.trident.test" for _ in range(n)])


def hex_tunnel(_):
    # hex_tunnel(): hex sample — بيجهّز عينة بأسماء فيها قيم ست عشرية
    n = rng.randint(24, 40)
    return names(spread(n), [rng.randbytes(16).hex() + ".exfil.trident.test" for _ in range(n)])


def split_tunnel(_):  # data in two labels, so no two queries share a parent
    # split_tunnel(): split sample — بيجهّز عينة بأسماء مقسّمة لاختبار التصنيف
    n = rng.randint(24, 40)
    return names(spread(n), [b32(12) + "." + b32(12) + ".exfil.trident.test" for _ in range(n)])


VARIANTS = {  # platform: (source of the scored window, harmless variants, harmful variants). A repeated entry is more common.
    "windows": ("Windows Security", dict(logons=(logons, 3), mistype=(mistype, 3), forgot=(forgot, 1), stale=(stale, 1)),
                dict(spray=(spray, 1), double=(lambda x: spray(x, 5, 7, 2), 1), no_success=(lambda x: spray(x, success=False), 1), low=(lambda x: spray(x, 3, 4), 1))),
    "linux": ("Linux auditd", dict(reads=(reads, 3), admin=(admin, 3), burst=(burst, 1), maintenance=(maintenance, 1)),
              dict(cron=(cron, 1), sudoers=(sudoers, 1), systemd=(systemd, 1), quiet_cron=(quiet_cron, 1))),
    "network": ("OPNsense", dict(lookups=(lookups, 4), page=(page, 2), cdn=(cdn, 2)),
                dict(tunnel=(tunnel, 1), slow_tunnel=(slow_tunnel, 1), hex_tunnel=(hex_tunnel, 1), split_tunnel=(split_tunnel, 1))),
}


def build():
    # build(): dataset plan — بيبني خطة التشغيل وبيحدد تصنيف كل عينة ومجموعتها
    runs = []
    for platform, (source, *classes) in VARIANTS.items():
        mine = []
        for split, (count, double) in SPLITS.items():
            for label, table in enumerate(classes):
                deck = [k for k, (_, weight) in table.items() for _ in range(weight)]
                deck = (deck * count)[:count] if len(deck) <= count else rng.sample(deck, count)
                for i, variant in enumerate(rng.sample(deck, count)):
                    minutes = 2 if i < double else 1
                    make = table[variant][0]
                    mine.append(dict(platform=platform, source=source, split=split, label=label, variant=variant,
                                     steps=[make(m == minutes - 1) for m in range(minutes)]))
        rng.shuffle(mine)  # classes and splits are mixed in time, so the hour of the day says nothing about the label
        at = 0
        for i, r in enumerate(mine):
            runs.append(dict(run=f"ds-{platform}-{i:03}", start=at, **r))
            at += len(r["steps"])
    return dict(seed=411, runs=runs)


def orders(plan, platform):
    """What a machine receives: no label, split or variant."""
    # orders(): platform schedule — بيرجّع للجهاز المواعيد والخطوات بس من غير تصنيفات
    return [dict(run=r["run"], minute=r["start"] + m, steps=s) for r in plan["runs"] if r["platform"] == platform for m, s in enumerate(r["steps"])]


if __name__ == "__main__":
    if len(sys.argv) == 3:
        print(json.dumps(orders(json.load(open(sys.argv[1])), sys.argv[2])))
    else:
        print(json.dumps(build(), indent=1))
