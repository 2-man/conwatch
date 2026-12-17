"""Reproduce the ConWatch SQL audit on synthetic data. No app or network required."""

import random
import sqlite3
import statistics
import tempfile
import time
from contextlib import closing
from pathlib import Path


# Snapshot of the relevant schema and queries at f88eb7e.
SCHEMA = """
CREATE TABLE traffic(ts INTEGER NOT NULL, rx INTEGER NOT NULL, tx INTEGER NOT NULL, ms INTEGER NOT NULL);
CREATE INDEX traffic_ts ON traffic(ts);
CREATE TABLE flows(
    minute INTEGER NOT NULL, app TEXT NOT NULL, ip TEXT NOT NULL, port INTEGER NOT NULL,
    udp INTEGER NOT NULL, rx INTEGER NOT NULL, tx INTEGER NOT NULL, lan INTEGER NOT NULL,
    PRIMARY KEY(minute, app, ip, port, udp));
"""
HOSTS = """
SELECT ip, SUM(rx), SUM(tx),
       (SELECT app FROM flows f2 WHERE f2.ip = flows.ip AND f2.minute >= ?1
        GROUP BY app ORDER BY SUM(rx+tx) DESC LIMIT 1)
FROM flows WHERE minute >= ?1 AND lan = 0
GROUP BY ip ORDER BY SUM(rx)+SUM(tx) DESC LIMIT ?2
"""
RANKED = """
WITH totals AS (
    SELECT ip, app, SUM(rx) AS r, SUM(tx) AS t
    FROM flows WHERE minute>=?1 AND lan=0 GROUP BY ip,app
), ranked AS (
    SELECT ip,app, SUM(r) OVER (PARTITION BY ip) AS rx, SUM(t) OVER (PARTITION BY ip) AS tx,
           ROW_NUMBER() OVER (PARTITION BY ip ORDER BY r+t DESC,app) AS pos FROM totals
)
SELECT ip,rx,tx,app FROM ranked WHERE pos=1 ORDER BY rx+tx DESC LIMIT ?2
"""
GRAPH = """
SELECT (ts/?1)*?1, SUM(rx)*1000.0/SUM(ms), SUM(tx)*1000.0/SUM(ms)
FROM traffic WHERE ts>=?2 GROUP BY (ts/?1) ORDER BY 1
"""


def measure(db, label, query, args):
    timings = []
    for _ in range(3):
        start = time.perf_counter()
        rows = db.execute(query, args).fetchall()
        timings.append((time.perf_counter() - start) * 1000)
    print(f"{label:24} {statistics.median(timings):8.1f} ms  ({len(rows)} rows)")
    return sorted(rows)


def run(db):
    print("SQLite", sqlite3.sqlite_version, "median of 3 runs")
    db.executescript(SCHEMA)
    rng = random.Random(77)
    with db:
        db.executemany(
            "INSERT INTO flows VALUES(?,?,?,?,?,?,?,?)",
            ((60 * (100 - i // 500), f"app{rng.randrange(12)}",
              f"10.0.{i % 500 // 250}.{i % 250 + 1}", 443, 0,
              rng.randrange(10000), 100, 0) for i in range(50000)),
        )
    baseline = measure(db, "Hosts original", HOSTS, (0, 3000))
    db.execute("CREATE INDEX bench_ip ON flows(ip,minute)")
    indexed = measure(db, "Hosts indexed", HOSTS, (0, 3000))
    db.execute("DROP INDEX bench_ip")
    ranked = measure(db, "Hosts ranked", RANKED, (0, 3000))
    if not baseline == indexed == ranked:
        raise ValueError("Host results differ on the fixture")

    # 30 full days. The production 30-day bucket is 8640 seconds, divisible by 60.
    with db:
        db.execute("""
            WITH RECURSIVE seq(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM seq WHERE i<2591999)
            INSERT INTO traffic SELECT i, 4096+i%131, 1024+i%37, 1000 FROM seq
        """)
        db.execute("""
            CREATE TABLE minutes AS
            SELECT (ts/60)*60 AS ts, SUM(rx) AS rx, SUM(tx) AS tx, SUM(ms) AS ms
            FROM traffic GROUP BY ts/60
        """)
        db.execute("CREATE INDEX minutes_ts ON minutes(ts)")
    raw = measure(db, "Graph seconds", GRAPH, (8640, 0))
    rollup = measure(db, "Graph minutes", GRAPH.replace("FROM traffic", "FROM minutes"), (8640, 0))
    if raw != rollup:
        raise ValueError("Graph results differ on the fixture")
    print("Both comparisons match on this fixture.")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        with closing(sqlite3.connect(Path(folder) / "bench.db")) as db:
            run(db)
