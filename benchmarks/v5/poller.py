"""Baseline: a periodic full-table snapshot comparator, run as its own process.

Every `--period` seconds (fixed schedule) it reads each leaf's bgpd Loc-RIB and
data plane and reports every key whose observed value is not the expected one.
It has no event triggers, no settle window, no debounce and no history. It shares
only the canonical key mapping (derive_expected) and table readers with the daemon.

    python -m benchmarks.v5.poller --out results/<run>/poller.jsonl --period 10
"""
from __future__ import annotations

import argparse
import json
import signal
import time
from pathlib import Path

from src.daemon.asic import AsicObserver
from src.daemon.control import ASIC_KINDS, KERNEL_KINDS, derive_expected, read_control, read_local_config, vty_for
from src.daemon.kernel import KernelObserver
from .lab import FRR, SONIC, ip_of, leaf, pid, short


class Target:
    def __init__(self, n: int) -> None:
        c = leaf(n)
        self.name, self.sonic = short(n), n in SONIC
        self.bgpd = vty_for(pid(c), "bgpd")
        zebra = vty_for(pid(c), "zebra")
        self.cfg = read_local_config(zebra)
        zebra.close()
        self.observer = AsicObserver(ip_of(c)) if self.sonic else KernelObserver(pid(c))
        self.vteps: set = set()

    def poll(self) -> list:
        kinds = ASIC_KINDS if self.sonic else KERNEL_KINDS
        expected = derive_expected(read_control(self.bgpd), self.cfg, self.vteps)
        expected = {k: v for k, v in expected.items() if k[0] in kinds}
        observed = self.observer.read(self.cfg, self.vteps, expected.keys())
        bad = [k for k in set(expected) | set(observed)
               if observed.get(k) not in expected.get(k, frozenset({None}))]
        return [list(k) for k in sorted(bad, key=repr)]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--period", type=float, default=10.0)
    args = ap.parse_args()
    targets = [Target(n) for n in FRR + SONIC]
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    start = time.monotonic()
    cycle = 0
    with args.out.open("a", buffering=1) as out:
        while not stop:
            rec = {"cycle": cycle, "start": time.monotonic(), "leaves": {}}
            for t in targets:
                t0 = time.monotonic()
                try:
                    rec["leaves"][t.name] = {"start": t0, "mismatch": t.poll(), "done": time.monotonic()}
                except Exception as exc:
                    rec["leaves"][t.name] = {"start": t0, "error": repr(exc), "done": time.monotonic()}
            rec["done"] = time.monotonic()
            out.write(json.dumps(rec) + "\n")
            cycle += 1
            next_at = start + cycle * args.period
            while not stop and time.monotonic() < next_at:
                time.sleep(min(0.2, max(0.0, next_at - time.monotonic())))


if __name__ == "__main__":
    main()
