"""Measure the real ConWatch server on a running instance (history endpoints and sampling gaps).

Usage: python tools/bench_history.py [port] [seconds]
Start the server first (e.g. `conwatch serve --port 8773`). While hammering the 30-day report endpoints from
several threads, it checks that the per-second sampler keeps writing (gap distribution of `traffic.ts` is read
from /api/overview at 1-second resolution) and prints request latency percentiles.
"""

import sys
import threading
import time
import urllib.request

port = int(sys.argv[1]) if len(sys.argv) > 1 else 8773
secs = int(sys.argv[2]) if len(sys.argv) > 2 else 30
base = f"http://127.0.0.1:{port}"
paths = ["/api/breakdown?range=2592000", "/api/overview?range=2592000", "/api/export.csv?range=2592000"]
lat, stop = [], time.time() + secs


def hammer(path):
    while time.time() < stop:
        t = time.time()
        urllib.request.urlopen(base + path).read()
        lat.append(time.time() - t)


start = int(time.time())
threads = [threading.Thread(target=hammer, args=(p,)) for p in paths for _ in range(2)]
[t.start() for t in threads]
[t.join() for t in threads]
time.sleep(5)
import json

ov = json.load(urllib.request.urlopen(f"{base}/api/overview?range={secs + 10}"))
have = sorted(p[0] for p in ov["series"] if p[0] >= start)
gaps = [b - a for a, b in zip(have, have[1:])]
lat.sort()
pct = lambda q: lat[min(len(lat) - 1, int(len(lat) * q))] * 1000
print(f"requests {len(lat)}  p50 {pct(.5):.0f} ms  p95 {pct(.95):.0f} ms  max {lat[-1] * 1000:.0f} ms")
print(f"samples {len(have)}  max gap {max(gaps) if gaps else 0} s  gaps>2s: {sum(g > 2 for g in gaps)}")
