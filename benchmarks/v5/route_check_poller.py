"""Third-party baseline: SONiC's own route_check.py, run on each SONiC leaf.

route_check.py compares APPL_DB route keys with ASIC_DB route entries (and, only
with suppress-fib-pending, FRR offload flags). SONiC's monit runs it every 5
cycles of 60 s and alerts after 3 failing cycles; here it runs back to back on a
fixed schedule of `--period` seconds so that its best case can be measured.

    python -m benchmarks.v5.route_check_poller --out results/<run>/route_check --period 10

One JSON line per run: leaf, start, done (time.monotonic), rc, reported prefixes.
"""
from __future__ import annotations

import argparse
import json
import re
import signal
import subprocess
import threading
import time
from pathlib import Path

from .lab import SONIC, leaf, short

PREFIX = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})\b")


def check_once(container: str) -> dict:
    start = time.monotonic()
    p = subprocess.run(["docker", "exec", container, "route_check.py"], capture_output=True, text=True,
                       timeout=120)
    done = time.monotonic()
    body = p.stdout.split("Failure results:", 1)[1].split("add:", 1)[0] if "Failure results:" in p.stdout else ""
    return {"start": start, "done": done, "rc": p.returncode, "prefixes": sorted(set(PREFIX.findall(body))),
            **({"stderr": p.stderr[-300:]} if p.returncode not in (0, 255) else {})}


def run_leaf(n: int, period: float, out: Path, stop: threading.Event) -> None:
    next_at = time.monotonic()
    with (out / f"{short(n)}.route_check.jsonl").open("a", buffering=1) as f:
        while not stop.is_set():
            try:
                rec = check_once(leaf(n))
            except Exception as exc:
                rec = {"start": next_at, "done": time.monotonic(), "error": repr(exc)}
            f.write(json.dumps(rec) + "\n")
            next_at = max(next_at + period, time.monotonic())
            stop.wait(max(0.0, next_at - time.monotonic()))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--period", type=float, default=10.0)
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    threads = [threading.Thread(target=run_leaf, args=(n, args.period, args.out, stop)) for n in SONIC]
    for t in threads:
        t.start()
    while not stop.is_set():
        time.sleep(0.2)
    for t in threads:
        t.join()


if __name__ == "__main__":
    main()
