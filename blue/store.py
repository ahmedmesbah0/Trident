import json
import os
import sqlite3
import threading
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from uuid import uuid4


def now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def uid():
    return str(uuid4())


def encode(x):
    return json.dumps(x, sort_keys=True, allow_nan=False)


class Store:
    def __init__(self, url=None):
        self.lock = threading.RLock()
        self.url = url or os.getenv("DATABASE_URL", "lab.db")
        self.pg = self.url.startswith("postgresql://")

    @contextmanager
    def transaction(self):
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
            yield self

    def sql(self, q, *params):
        return self.conn.execute(q.replace("?", "%s") if self.pg else q, params)

    def table(self, k):
        return k if k in ("tags", "truth", "audit") else "records"

    def get(self, k, i):
        r = self.sql(
            f"select value from {self.table(k)} where kind=? and id=?", k, i
        ).fetchone()
        return json.loads(r[0]) if r else None

    def all(self, k):
        return [
            json.loads(v)
            for (v,) in self.sql(
                f"select value from {self.table(k)} where kind=? order by id", k
            )
        ]

    def put(self, k, i, v, replace=False):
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
        self.put("audit", uid(), dict(at=now(), **data))
