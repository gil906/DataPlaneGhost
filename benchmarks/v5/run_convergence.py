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

from .lab import FRR, ROOT, SONIC, advertise, asic_db, leaf, pid, sh, short, withdraw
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


def bgpd_pids() -> list:
    pids = []
    for n in FRR + SONIC:
        top = sh(["docker", "top", leaf(n), "-eo", "pid,comm"]).stdout.split("\n")[1:]
        pids += [int(line.split()[0]) for line in top if line.split()[1:] == ["bgpd"]]
    assert len(pids) == len(FRR + SONIC), "bgpd pid discovery failed"
    return pids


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


class Daemon:
    def __init__(self, out: Path) -> None:
        out.mkdir(parents=True, exist_ok=True)
        self.dir = out / "daemon"
        self.proc = subprocess.Popen([sys.executable, "-m", "src.daemon", "--lab", "dpg5", "--all",
                                      "--out", str(self.dir)], cwd=ROOT,
                                     stdout=(out / "daemon.log").open("a"), stderr=subprocess.STDOUT)
        t0 = time.monotonic()
        while time.monotonic() - t0 < 90:
            files = [self.dir / f"{short(n)}.status.json" for n in FRR + SONIC]
            if all(f.exists() for f in files):
                states = [json.loads(f.read_text()) for f in files]
                if all(s["t_mono"] > t0 and s["ready"] and s["bmp_up"] for s in states):
                    break
            time.sleep(0.5)
        else:
            self.stop()
            raise RuntimeError("daemon not ready")
        time.sleep(3)
        self.pids = [self.proc.pid, *json.loads((self.dir / "daemon_pids.json").read_text()).values()]

    def stop(self) -> None:
        self.proc.send_signal(signal.SIGTERM)
        self.proc.wait(timeout=60)


class Sampler:
    def __init__(self, path: Path, bgpd: list) -> None:
        self.out, self.bgpd = path.open("a", buffering=1), bgpd

    def start(self, daemon) -> None:
        self.daemon = daemon
        self.t = time.monotonic()
        self.d0 = sum(cpu_s(p) for p in daemon.pids) if daemon else 0.0
        self.b0 = sum(cpu_s(p) for p in self.bgpd)

    def stop(self, phase: str, block: int) -> None:
        wall = time.monotonic() - self.t
        rec = {"phase": phase, "block": block, "daemon": self.daemon is not None, "wall_s": round(wall, 3),
               "bgpd_cpu_s": round(sum(cpu_s(p) for p in self.bgpd) - self.b0, 3)}
        if self.daemon:
            rec["daemon_cpu_s"] = round(sum(cpu_s(p) for p in self.daemon.pids) - self.d0, 3)
            rec["daemon_rss_mib"] = round(sum(rss_mib(p) for p in self.daemon.pids), 1)
        self.out.write(json.dumps(rec) + "\n")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--blocks", type=int, default=15, help="blocks per condition")
    ap.add_argument("--events", type=int, default=20, help="advertise+withdraw pairs per block")
    ap.add_argument("--idle", type=float, default=60.0, help="idle seconds per sampled block")
    ap.add_argument("--seed", type=int, default=11)
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    rng = random.Random(args.seed)
    order = [True, False] * args.blocks
    rng.shuffle(order)
    (args.out / "run_meta.json").write_text(json.dumps(
        {"seed": args.seed, "blocks_per_condition": args.blocks, "events_per_block": args.events,
         "block_order_daemon_on": order, "idle_s": args.idle,
         "idle_blocks_per_condition": IDLE_BLOCKS_PER_CONDITION, "started_wall": time.time()}))
    reset_lab()
    watch = Watch()
    samples = (args.out / "samples.jsonl").open("a", buffering=1)
    sampler = Sampler(args.out / "resources.jsonl", bgpd_pids())
    seq = 0
    idle_done = {True: 0, False: 0}
    for b, on in enumerate(order):
        daemon = Daemon(args.out) if on else None
        try:
            time.sleep(8)
            if idle_done[on] < IDLE_BLOCKS_PER_CONDITION:
                idle_done[on] += 1
                sampler.start(daemon)
                time.sleep(args.idle)
                sampler.stop("idle", b)
            watch.drain()
            sampler.start(daemon)
            for e in range(args.events):
                seq += 1
                origin, t = rng.choice(FRR), rng.randint(1, 4)
                prefix = f"10.20{t}.{100 + seq % 150}.0/24"
                for op, action, kop in (("advertise", advertise, "add"), ("withdraw", withdraw, "del")):
                    watch.drain()
                    t_cmd = time.monotonic()
                    action(origin, t, prefix)
                    seen = watch.wait(prefix, kop)
                    rec = {"block": b, "event": e, "daemon": on, "op": op, "origin": short(origin),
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
            sampler.stop("churn", b)
        finally:
            if daemon:
                daemon.stop()
        print(f"block {b + 1}/{len(order)} daemon={'on' if on else 'off'} done", flush=True)


if __name__ == "__main__":
    main()
