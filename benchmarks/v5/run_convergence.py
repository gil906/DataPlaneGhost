"""BGP-driven convergence with the daemon off vs on, plus CPU/RSS overhead.

A measurement process (independent of the daemon) timestamps RTNETLINK route
events in every FRR leaf netns and ASIC_DB keyspace events on every SONiC leaf.
A dedicated reader thread stamps each event as it arrives, so the time spent in
the (blocking) command that triggers the change does not enter the measurement.
A remote FRR leaf advertises/withdraws a prefix; latency = observer FIB change
minus the same change in the origin's own kernel FIB (both CLOCK_MONOTONIC,
user-space receive times).  Daemon-on / daemon-off blocks run in seeded random
order; idle CPU is sampled in the first five blocks of each condition.

    python -m benchmarks.v5.run_convergence --out results/convergence --blocks 10 --events 20
"""
from __future__ import annotations

import argparse
import json
import os
import queue
import random
import select
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

from .lab import FRR, ROOT, SONIC, advertise, asic_db, leaf, pid, sh, short, wait_quiet, withdraw
from .nl import RouteEvents
from .run_faults import reset_lab

TICK = os.sysconf("SC_CLK_TCK")
IDLE_BLOCKS_PER_CONDITION = 5


class Watch:
    def __init__(self) -> None:
        self.kernel = {RouteEvents(pid(leaf(n))): n for n in FRR}
        self.asic = {}
        for n in SONIC:
            ps = asic_db(leaf(n)).pubsub(ignore_subscribe_messages=True)
            ps.psubscribe("__keyspace@1__:ASIC_STATE:SAI_OBJECT_TYPE_ROUTE_ENTRY:*")
            while ps.get_message(timeout=0.5) is not None:
                pass
            self.asic[ps.connection._sock] = (n, ps)
        self.queue: queue.Queue = queue.Queue()
        self.failed = None
        self.thread = threading.Thread(target=self._read_forever, daemon=True)
        self.thread.start()

    def _read_forever(self) -> None:
        try:
            while True:
                ready, _, _ = select.select([*self.kernel, *self.asic], [], [], 1.0)
                for r in ready:
                    now = time.monotonic()
                    if r in self.kernel:
                        for op, prefix, _table in r.read():
                            self.queue.put((self.kernel[r], prefix, op, now))
                        continue
                    n, ps = self.asic[r]
                    while True:
                        msg = ps.get_message(timeout=0.0)
                        if msg is None:
                            break
                        chan, data = msg["channel"], msg["data"]
                        if '"dest":"' in chan and data in ("hset", "del"):
                            prefix = chan.split('"dest":"', 1)[1].split('"', 1)[0]
                            self.queue.put((n, prefix, "add" if data == "hset" else "del", now))
        except Exception as exc:  # surfaced by the main thread; never silently lose events
            self.failed = exc

    def drain(self) -> None:
        """Discard queued events until the lab has been quiet for 200 ms."""
        while True:
            try:
                self.queue.get(timeout=0.2)
            except queue.Empty:
                return

    def wait(self, prefix: str, op: str, timeout: float = 8.0) -> dict:
        seen: dict = {}
        end = time.monotonic() + timeout
        while len(seen) < len(FRR + SONIC):
            if self.failed:
                raise RuntimeError(f"event reader died: {self.failed!r}")
            try:
                n, p, o, t = self.queue.get(timeout=max(0.0, end - time.monotonic()))
            except queue.Empty:
                break
            if p == prefix and o == op:
                seen.setdefault(n, t)
        return seen


def cpu_s(p: int) -> float:
    try:
        f = Path(f"/proc/{p}/stat").read_text().rsplit(")", 1)[1].split()
        return (int(f[11]) + int(f[12])) / TICK
    except FileNotFoundError:
        return 0.0


def rss_mib(p: int) -> float:
    try:
        for line in Path(f"/proc/{p}/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) / 1024
    except FileNotFoundError:
        pass
    return 0.0


CONDITIONS = ("off", "incremental", "full", "poll1", "poll2", "poll10")


class Daemon:
    """The detector under test: the daemon in either mode, or per-leaf pollers."""

    def __init__(self, out: Path, condition: str = "incremental") -> None:
        out.mkdir(parents=True, exist_ok=True)
        self.condition = condition
        self.dir = out / f"{condition}_{time.monotonic_ns()}"
        if condition.startswith("poll"):
            cmd = ["benchmarks.v5.poller", "--per-leaf", "--out", str(self.dir.resolve()),
                   "--period", condition[4:]]
        else:
            cmd = ["src.daemon", "--lab", "dpg5", "--all", "--out", str(self.dir), "--mode", condition]
        self.dir.mkdir(parents=True, exist_ok=True)
        self.proc = subprocess.Popen([sys.executable, "-m", *cmd], cwd=ROOT,
                                     stdout=(out / "detector.log").open("a"), stderr=subprocess.STDOUT)
        t0 = time.monotonic()
        while not self.ready(t0):
            if time.monotonic() - t0 > 180 or self.proc.poll() is not None:
                self.stop()
                raise RuntimeError(f"{condition} not ready")
            time.sleep(0.5)
        time.sleep(3)
        children = sh(["pgrep", "-P", str(self.proc.pid)]).stdout.split()
        self.pids = [self.proc.pid, *map(int, children)]
        assert len(self.pids) == len(FRR + SONIC) + 1, f"expected 8 per-leaf processes, got {self.pids}"

    def ready(self, t0: float) -> bool:
        if self.condition.startswith("poll"):
            return all((f := self.dir / f"{short(n)}.jsonl").exists() and f.stat().st_size > 0
                       for n in FRR + SONIC)
        files = [self.dir / f"{short(n)}.status.json" for n in FRR + SONIC]
        if not all(f.exists() for f in files):
            return False
        states = [json.loads(f.read_text()) for f in files]
        return all(s["t_mono"] > t0 and s["ready"] and s["bmp_up"] for s in states)

    def stop(self) -> None:
        self.proc.send_signal(signal.SIGTERM)
        self.proc.wait(timeout=60)


def pids_of(comm: str, leaves: list) -> list:
    pids = []
    for n in leaves:
        top = sh(["docker", "top", leaf(n), "-eo", "pid,comm"]).stdout.split("\n")[1:]
        found = [int(line.split()[0]) for line in top if line.split()[1:] == [comm]]
        assert len(found) == 1, f"{comm} pid discovery failed on leaf {n}"
        pids += found
    return pids


class Sampler:
    def __init__(self, path: Path) -> None:
        self.out = path.open("a", buffering=1)
        self.groups = {"bgpd": pids_of("bgpd", FRR + SONIC), "redis": pids_of("redis-server", SONIC)}

    def start(self, detector) -> None:
        self.detector = detector
        self.t = time.monotonic()
        self.d0 = sum(cpu_s(p) for p in detector.pids) if detector else 0.0
        self.g0 = {g: sum(cpu_s(p) for p in pids) for g, pids in self.groups.items()}

    def stop(self, phase: str, block: int, condition: str) -> None:
        wall = time.monotonic() - self.t
        rec = {"phase": phase, "block": block, "condition": condition, "wall_s": round(wall, 3),
               "load1": os.getloadavg()[0]}
        for g, pids in self.groups.items():
            rec[f"{g}_cpu_s"] = round(sum(cpu_s(p) for p in pids) - self.g0[g], 3)
        if self.detector:
            rec["detector_cpu_s"] = round(sum(cpu_s(p) for p in self.detector.pids) - self.d0, 3)
            rec["detector_rss_mib"] = round(sum(rss_mib(p) for p in self.detector.pids), 1)
        self.out.write(json.dumps(rec) + "\n")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--conditions", default=",".join(CONDITIONS))
    ap.add_argument("--blocks", type=int, default=12, help="blocks per condition")
    ap.add_argument("--events", type=int, default=20, help="advertise+withdraw pairs per block")
    ap.add_argument("--idle", type=float, default=60.0, help="idle seconds per sampled block")
    ap.add_argument("--seed", type=int, default=11)
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    conditions = args.conditions.split(",")
    rng = random.Random(args.seed)
    # Randomised complete blocks: each round runs every condition once, in random order.
    order = []
    for _ in range(args.blocks):
        order += rng.sample(conditions, len(conditions))
    (args.out / "run_meta.json").write_text(json.dumps(
        {"seed": args.seed, "blocks_per_condition": args.blocks, "events_per_block": args.events,
         "block_order": order, "idle_s": args.idle,
         "idle_blocks_per_condition": IDLE_BLOCKS_PER_CONDITION, "started_wall": time.time()}))
    reset_lab()
    watch = Watch()
    samples = (args.out / "samples.jsonl").open("a", buffering=1)
    sampler = Sampler(args.out / "resources.jsonl")
    seq = 0
    idle_done = {c: 0 for c in conditions}
    for b, condition in enumerate(order):
        wait_quiet(600)
        detector = None if condition == "off" else Daemon(args.out, condition)
        try:
            time.sleep(8 if detector is None else 35)  # past the first periodic resync
            if idle_done[condition] < IDLE_BLOCKS_PER_CONDITION:
                idle_done[condition] += 1
                sampler.start(detector)
                time.sleep(args.idle)
                sampler.stop("idle", b, condition)
            watch.drain()
            sampler.start(detector)
            for e in range(args.events):
                seq += 1
                origin, t = rng.choice(FRR), rng.randint(1, 4)
                prefix = f"10.20{t}.{100 + seq % 150}.0/24"
                for op, action, kop in (("advertise", advertise, "add"), ("withdraw", withdraw, "del")):
                    watch.drain()
                    t_cmd = time.monotonic()
                    action(origin, t, prefix)
                    seen = watch.wait(prefix, kop)
                    rec = {"block": b, "event": e, "condition": condition, "op": op, "origin": short(origin),
                           "prefix": prefix, "latency_ms": {}, "missing": 0}
                    if origin in seen:
                        rec["latency_ms"] = {short(n): round((seen[n] - seen[origin]) * 1000, 3)
                                             for n in seen if n != origin}
                        rec["missing"] = len(FRR + SONIC) - len(seen)
                        rec["command_to_origin_ms"] = round((seen[origin] - t_cmd) * 1000, 3)
                    else:
                        rec["missing"] = len(FRR + SONIC)
                    samples.write(json.dumps(rec) + "\n")
                    time.sleep(rng.uniform(0.3, 1.0))
            sampler.stop("churn", b, condition)
        finally:
            if detector:
                detector.stop()
        print(f"block {b + 1}/{len(order)} {condition} done", flush=True)


if __name__ == "__main__":
    main()
