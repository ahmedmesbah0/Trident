"""Compare Python fixture adapter overhead on an equal in-memory workload."""

import json
import tempfile
import time
import tracemalloc
from pathlib import Path

from blue.events import ingest
from blue.linux import linux
from blue.store import Store
from blue.windows import windows


def run(platform, on):
    rows = [
        dict(
            time="2026-12-01T10:00:00Z",
            channel="Security",
            host="client",
            code=4624,
            record_id=str(i),
        )
        if platform == "Windows"
        else dict(
            timestamp_utc="2026-12-01T10:00:00Z",
            source="audit",
            raw_log="job",
            host_id="linux",
            record_id=str(i),
        )
        for i in range(500)
    ]
    with (
        tempfile.TemporaryDirectory() as tmp,
        Store(str(Path(tmp) / "bench.db")).transaction() as db,
    ):
        tracemalloc.start()
        start = time.process_time()
        wall = time.perf_counter()
        for row in rows:
            data = json.loads(json.dumps(row))
            if on:
                ingest(db, windows(data) if platform == "Windows" else linux([data])[0])
        ms = 1000 * (time.perf_counter() - wall)
        cpu = 1000 * (time.process_time() - start)
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        n = len(db.all("events"))
        if on:
            assert n == len(rows)
        return dict(
            platform=platform,
            collect=on,
            records=len(rows),
            stored=n,
            lost=len(rows) - n if on else None,
            cpu_ms=cpu,
            mean_ms=ms / len(rows),
            python_peak_bytes=peak,
        )


if __name__ == "__main__":
    print(
        json.dumps(
            [run(p, b) for p in ["Linux", "Windows"] for b in (False, True)], indent=2
        )
    )
