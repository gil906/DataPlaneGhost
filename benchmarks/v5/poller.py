"""Baseline: a periodic full-table snapshot comparator, run as its own process.

Every `--period` seconds (fixed schedule) it reads each leaf's bgpd Loc-RIB and
data plane and reports every key whose observed value is not the expected one.
It has no event triggers, no settle window, no debounce and no history. It shares
only the canonical key mapping (derive_expected) and table readers with the daemon.

Sequential mode (one process reads the 8 leaves one after another, used by
run_faults):

    python -m benchmarks.v5.poller --out results/<run>/poller.jsonl --period 10

Per-leaf mode (one process per leaf like the daemon's sidecars, so the leaves are
read concurrently; used by run_transient). Writes <out>/<leaf>.jsonl, one record
per read: cycle, start, done (time.monotonic), mismatching keys, cumulative CPU
time of that process, overrun count:

    python -m benchmarks.v5.poller --per-leaf --out results/<run>/poller_p1 --period 1
"""
from __future__ import annotations

import argparse
import ctypes
import json
import signal
import subprocess
import sys
import time
from pathlib import Path

from src.daemon.asic import AsicObserver
from src.daemon.control import ASIC_KINDS, KERNEL_KINDS, derive_expected, read_control, read_local_config, vty_for
from src.daemon.kernel import KernelObserver
from .lab import FRR, ROOT, SONIC, ip_of, leaf, pid, short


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
        self.t_data, self.values = 0.0, []  # of the last poll: data-read start, observed values

    def unsubscribe(self) -> None:
        """A poller never consumes change events: close the observer's event channel so that
        it cannot buffer without bound (Redis has no pub/sub output limit on these leaves)."""
        for attr in ("events", "pubsub"):
            channel = getattr(self.observer, attr, None)
            if channel is not None:
                channel.close()

    def poll(self) -> list:
        kinds = ASIC_KINDS if self.sonic else KERNEL_KINDS
        expected = derive_expected(read_control(self.bgpd), self.cfg, self.vteps)
        expected = {k: v for k, v in expected.items() if k[0] in kinds}
        self.t_data = time.monotonic()  # the daemon's t_obs
        observed = self.observer.read(self.cfg, self.vteps, expected.keys())
        bad = sorted((k for k in set(expected) | set(observed)
                      if observed.get(k) not in expected.get(k, frozenset({None}))), key=repr)
        self.values = [list(observed[k]) if k in observed else None for k in bad]
        return [list(k) for k in bad]


def next_slot(scheduled: float, period: float, done: float) -> tuple:
    """(start of the next read, overrun). A read that ran past its next slot starts the
    next one immediately; the schedule continues from there (no catch-up burst)."""
    nxt = scheduled + period
    return (done, True) if done > nxt else (nxt, False)


def leaf_loop(n: int, out_dir: Path, period: float) -> None:
    ctypes.CDLL(None).prctl(1, signal.SIGTERM)  # PR_SET_PDEATHSIG: no orphaned pollers
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    signal.signal(signal.SIGINT, lambda *_: stop.append(1))
    target = Target(n)
    target.unsubscribe()
    cycle = overruns = 0
    scheduled = time.monotonic()
    with (out_dir / f"{target.name}.jsonl").open("a", buffering=1) as out:
        while not stop:
            while not stop and time.monotonic() < scheduled:
                time.sleep(min(0.05, max(0.0, scheduled - time.monotonic())))
            if stop:
                break
            rec = {"cycle": cycle, "scheduled": scheduled, "start": time.monotonic()}
            try:
                rec["mismatch"] = target.poll()
                rec["t_data"], rec["observed"] = target.t_data, target.values
            except Exception as exc:
                rec["error"] = repr(exc)
            rec["done"] = time.monotonic()
            scheduled, overrun = next_slot(scheduled, period, rec["done"])
            overruns += overrun
            rec.update(cpu_s=time.process_time(), overrun=overrun, overruns=overruns)
            out.write(json.dumps(rec) + "\n")
            cycle += 1


def supervise(out_dir: Path, period: float) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "poller_params.json").write_text(json.dumps({"period_s": period, "mode": "per-leaf"}))
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    signal.signal(signal.SIGINT, lambda *_: stop.append(1))
    children = [subprocess.Popen([sys.executable, "-m", "benchmarks.v5.poller", "--leaf", str(n),
                                  "--out", str(out_dir.resolve()), "--period", str(period)], cwd=ROOT)
                for n in FRR + SONIC]
    while not stop and all(c.poll() is None for c in children):
        time.sleep(0.2)
    died = not stop
    for c in children:
        c.terminate()
    for c in children:
        try:
            c.wait(timeout=30)
        except subprocess.TimeoutExpired:
            c.kill()
    return 1 if died else 0


def sequential(out_path: Path, period: float) -> None:
    targets = [Target(n) for n in FRR + SONIC]
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    start = time.monotonic()
    cycle = 0
    with out_path.open("a", buffering=1) as out:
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
            next_at = start + cycle * period
            while not stop and time.monotonic() < next_at:
                time.sleep(min(0.2, max(0.0, next_at - time.monotonic())))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True, type=Path,
                    help="output file (sequential mode) or directory (per-leaf mode)")
    ap.add_argument("--period", type=float, default=10.0)
    ap.add_argument("--per-leaf", action="store_true", help="one process per leaf")
    ap.add_argument("--leaf", type=int, help=argparse.SUPPRESS)  # child of --per-leaf
    args = ap.parse_args()
    if args.leaf is not None:
        leaf_loop(args.leaf, args.out, args.period)
    elif args.per_leaf:
        sys.exit(supervise(args.out, args.period))
    else:
        sequential(args.out, args.period)


if __name__ == "__main__":
    main()
