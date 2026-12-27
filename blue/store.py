import json
import os
import sqlite3
import threading
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from uuid import uuid4


def now():
    # now(): current UTC timestamp as ISO text — بيرجّع الوقت دلوقتي بصيغة UTC كنص
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def uid():
    # uid(): random UUID string — بيولّد مُعرّف فريد عشوائي
    return str(uuid4())


def encode(x):
    # encode(): stable JSON dump — بيحوّل الحاجة لـ JSON مرتّب وثابت
    return json.dumps(x, sort_keys=True, allow_nan=False)


class Store:
    def __init__(self, url=None):
        # __init__(): set up lock, url and pg flag — بيجهّز القفل والرابط وبيحدد نوع قاعدة البيانات
        self.lock = threading.RLock()
        self.url = url or os.getenv("DATABASE_URL", "lab.db")
        self.pg = self.url.startswith("postgresql://")

    @contextmanager
    def transaction(self):
        # transaction(): open a locked DB transaction and ensure tables — بيفتح ترانزاكشن مقفول ويضمن وجود الجداول
        if self.pg:
            import psycopg

            connection = psycopg.connect(self.url)
        else:
            connection = sqlite3.connect(self.url)
        with self.lock, closing(connection), connection:
            self.conn = connection
            if self.pg:
                self.sql("select pg_advisory_xact_lock(411)")
            else:
                self.sql("begin immediate")
            for name in ["records", "tags", "truth", "audit"]:
                self.sql(
                    f"create table if not exists {name}(kind text,id text,value text,primary key(kind,id))"
                )
            if not self.pg:
                self.sql(
                    "create index if not exists events_at on records("
                    "json_extract(value,'$.source'),json_extract(value,'$.timestamp_utc'),"
                    "json_extract(value,'$.kind')) where kind='events'"
                )
            yield self

    def sql(self, q, *params):
        # sql(): run a query, swapping the placeholder per backend — بينفّذ الكويري ويبدّل علامة الـ placeholder حسب الداتابيز
        return self.conn.execute(q.replace("?", "%s") if self.pg else q, params)

    def table(self, k):
        # table(): map a kind to its physical table — بيحدّد الجدول الفيزيكي لنوع الريكورد
        return k if k in ("tags", "truth", "audit") else "records"

    def get(self, k, i):
        # get(): fetch one record by kind and id — بيجيب سجل واحد بالنوع والمعرّف
        r = self.sql(
            f"select value from {self.table(k)} where kind=? and id=?", k, i
        ).fetchone()
        return json.loads(r[0]) if r else None

    def all(self, k):
        # all(): list every record of a kind — بيرجّع كل الريكوردز من نوع معيّن
        return [
            json.loads(v)
            for (v,) in self.sql(
                f"select value from {self.table(k)} where kind=? order by id", k
            )
        ]

    def path(self, name):
        # path(): JSON field accessor per backend — بيبني تعبير الوصول لحقل JSON حسب الداتابيز
        return (
            f"value::json->>'{name}'" if self.pg else f"json_extract(value,'$.{name}')"
        )

    def recent(self, k, since=None, until=None, source=None, limit=None):
        """Bounded read, newest first. Timestamps are canonical UTC text ending in Z.

        Text order differs from time order only inside one second, so callers that
        need an exact window pad it and filter precisely."""
        # recent(): bounded newest-first read with optional filters — بيقرأ أحدث الريكوردز بحدود وفلاتر اختيارية
        query, args = f"select value from {self.table(k)} where kind=?", [k]
        stamp = self.path("timestamp_utc")
        for clause, value in (
            (f"{self.path('source')}=?", source),
            (f"{stamp}>=?", since),
            (f"{stamp}<=?", until),
        ):
            if value is not None:
                query += " and " + clause
                args.append(value)
        query += f" order by {stamp} desc"
        if limit:
            query += f" limit {int(limit)}"
        return [json.loads(v) for (v,) in self.sql(query, *args)]

    def tally(self, k, *names):
        """Exact counts grouped by JSON fields, computed by the database."""
        # tally(): DB-side grouped counts — بيحسب الأعداد مجمّعة من الداتابيز نفسها
        fields = ",".join(self.path(n) for n in names)
        rows = self.sql(
            f"select {fields},count(*) from {self.table(k)} where kind=? group by {fields}",
            k,
        ).fetchall()
        return {r[0] if len(names) == 1 else tuple(r[:-1]): r[-1] for r in rows}

    def prune(self, k, source, keep):
        """Drop records of one source older than its newest `keep`."""
        # prune(): drop old records, keep newest N per source — بيمسح القديم ويسيب أحدث N لكل مصدر
        stamp = self.path("timestamp_utc")
        return self.sql(
            f"delete from {self.table(k)} where kind=? and {self.path('source')}=? and {stamp}<"
            f"(select {stamp} from {self.table(k)} where kind=? and {self.path('source')}=?"
            f" order by {stamp} desc limit 1 offset {max(0, int(keep) - 1)})",
            k,
            source,
            k,
            source,
        ).rowcount

    def put(self, k, i, v, replace=False):
        # put(): insert or optionally replace a record — بيضيف ريكورد أو يستبدله لو مسموح
        old = self.get(k, i)
        if old is not None:
            if old == v:
                return 200
            if not replace or k == "audit":
                return 409
            self.sql(
                f"update {self.table(k)} set value=? where kind=? and id=?",
                encode(v),
                k,
                i,
            )
            return 200
        self.sql(f"insert into {self.table(k)} values(?,?,?)", k, i, encode(v))
        return 201

    def log(self, **data):
        # log(): append an audit entry stamped with now — بيضيف سطر في سجل التدقيق مختوم بالوقت
        self.put("audit", uid(), dict(at=now(), **data))
