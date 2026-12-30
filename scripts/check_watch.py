#!/usr/bin/env python3
"""Read-only check of the convergence event reader while something else drives the fabric.

Prints, for prefixes whose install was seen on several leaves, how far apart the
leaves' events were.  It changes nothing in the lab.
"""
import sys
import time
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from benchmarks.v5.run_convergence import Watch  # noqa: E402

watch = Watch()
first: dict = defaultdict(dict)
end = time.monotonic() + float(sys.argv[1] if len(sys.argv) > 1 else 30)
while time.monotonic() < end:
    try:
        n, prefix, op, t = watch.queue.get(timeout=1)
    except Exception:
        continue
    if prefix.startswith("10.2"):
        for key, seen in list(first.items()):
            if key[:2] == (prefix, op) and t - min(seen.values()) < 3:
                seen.setdefault(n, t)
                break
        else:
            first[(prefix, op, round(t, 2))] = {n: t}
print("reader failure:", watch.failed)
shown = 0
for (prefix, op, _), seen in first.items():
    if len(seen) >= 6 and shown < 6:
        base = min(seen.values())
        print(prefix, op, {k: round((v - base) * 1000, 1) for k, v in sorted(seen.items())})
        shown += 1
