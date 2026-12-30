#!/usr/bin/env python3
"""Debug helper: print trace changes (relative time) for keys containing a needle, plus alerts."""
import json
import sys
from pathlib import Path

run, leaf, needle = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
t0 = None
for line in (run / f"{leaf}.trace.jsonl").open():
    d = json.loads(line)
    t0 = t0 or d["t"]
    for part in ("expected", "observed"):
        for k, v in d[part]:
            if needle in json.dumps(k):
                print(round(d["t"] - t0, 3), part, k, v)
for f in sorted(run.glob(f"{leaf}.*.alerts.jsonl")):
    for line in f.open():
        a = json.loads(line)
        print(f.name, a["kind"], round(a["t_mono"] - t0, 3), a["key"], a["reason"], a["expected"], a["observed"])
