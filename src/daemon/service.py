"""Per-leaf sidecar: change triggers + control/data-plane reads + decision engines."""
from __future__ import annotations

import json
import os
import pathlib
import select
import signal
import socket
import subprocess
import time
from typing import Dict, List, Optional

from .asic import AsicObserver
from .bmp import BMPStream
from .control import ASIC_KINDS, KERNEL_KINDS, derive_expected, read_control, read_local_config, vty_for
from .engine import Engine
from .kernel import KernelObserver, netns

BMP_PORT = 11019


def docker_inspect(container: str, fmt: str) -> str:
    return subprocess.run(["docker", "inspect", "-f", fmt, container], check=True,
                          capture_output=True, text=True).stdout.strip()


class LeafDaemon:
    """Verifies one leaf. Triggers: BMP messages, data-plane events, periodic resync and
    engine deadlines. Every evaluation re-reads bgpd (if dirty) and then the data plane."""

    def __init__(self, container: str, out_dir: pathlib.Path, engines: List[Engine], coalesce: float = 0.02,
                 resync: float = 2.0, min_control_interval: float = 0.1, port: int = BMP_PORT,
                 trace: bool = False) -> None:
        self.container = container
        self.name = container.split("-", 2)[-1]
        self.sonic = "sonic" in docker_inspect(container, "{{.Config.Image}}")
        self.pid = int(docker_inspect(container, "{{.State.Pid}}"))
        self.engines = engines
        self.coalesce, self.resync, self.min_control_interval = coalesce, resync, min_control_interval
        self.out = out_dir
        self.out.mkdir(parents=True, exist_ok=True)
        if self.sonic:
            ip = docker_inspect(container, "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}")
            self.observer = AsicObserver(ip)
        else:
            self.observer = KernelObserver(self.pid)
        self.bgpd, self.zebra = vty_for(self.pid, "bgpd"), vty_for(self.pid, "zebra")
        self.cfg = read_local_config(self.zebra)
        with netns(self.pid):
            self.server = socket.socket()
            self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server.bind(("127.0.0.1", port))
            self.server.listen(1)
        self.conn: Optional[socket.socket] = None
        self.stream = BMPStream()
        self.control = None
        self.control_dirty = True
        self.last_control = 0.0
        self.control_at = 0.0
        self.vteps: set = set()
        self.alert_files = {e.name: open(self.out / f"{self.name}.{e.name}.alerts.jsonl", "a", buffering=1)
                            for e in engines}
        self.trace = open(self.out / f"{self.name}.trace.jsonl", "a", buffering=1) if trace else None
        self.last_trace = ({}, {})
        self.stats = {"evaluations": 0, "control_reads": 0, "control_errors": 0, "data_events": 0,
                      "bmp_messages": 0, "eval_ms_total": 0.0, "eval_ms_max": 0.0, "errors": 0}
        self.n_expected = self.n_observed = 0
        self.running = True

    def log(self, msg: str) -> None:
        print(f"{time.strftime('%H:%M:%S')} {self.name}: {msg}", flush=True)

    # -- triggers ------------------------------------------------------
    def accept(self) -> None:
        conn, _ = self.server.accept()
        if self.conn:
            self.conn.close()
        self.conn, self.stream = conn, BMPStream()
        self.log("BMP session up (change trigger)")

    def read_bmp(self) -> bool:
        data = self.conn.recv(1 << 16)
        if not data:
            self.conn.close()
            self.conn = None
            self.log("BMP session closed; relying on data events and periodic resync")
            return False
        n = len(self.stream.feed(data))
        self.stats["bmp_messages"] += n
        return n > 0

    # -- verification ---------------------------------------------------
    def evaluate(self) -> None:
        t0 = time.monotonic()
        if self.control_dirty or self.control is None:
            try:
                self.control = read_control(self.bgpd)
                self.control_at = time.monotonic()
                self.control_dirty = False
                self.stats["control_reads"] += 1
            except Exception as exc:  # bgpd busy/restarting: do not judge with stale intent
                self.stats["control_errors"] += 1
                self.log(f"control read failed: {exc!r}")
                return
            self.last_control = t0
        kinds = ASIC_KINDS if self.sonic else KERNEL_KINDS
        expected = derive_expected(self.control, self.cfg, self.vteps)
        expected = {k: v for k, v in expected.items() if k[0] in kinds}
        try:
            observed = self.observer.read(self.cfg, self.vteps, expected.keys())
        except Exception as exc:
            self.stats["errors"] += 1
            self.log(f"data-plane read failed: {exc!r}")
            return
        now = time.monotonic()
        for engine in self.engines:
            for rec in engine.step(expected, observed, now):
                rec["t_wall"] = time.time()
                rec["leaf"] = self.name
                self.alert_files[engine.name].write(json.dumps(rec) + "\n")
        if self.trace:
            self.write_trace(expected, observed, now)
        ms = (time.monotonic() - t0) * 1000
        self.stats["evaluations"] += 1
        self.stats["eval_ms_total"] += ms
        self.stats["eval_ms_max"] = max(self.stats["eval_ms_max"], ms)
        self.n_expected, self.n_observed = len(expected), len(observed)

    def write_trace(self, expected: Dict, observed: Dict, now: float) -> None:
        old_e, old_o = self.last_trace
        de = [[list(k), sorted(map(list, expected.get(k, [])), key=repr) or None]
              for k in set(old_e) | set(expected) if old_e.get(k) != expected.get(k)]
        do = [[list(k), list(observed[k]) if k in observed else None]
              for k in set(old_o) | set(observed) if old_o.get(k) != observed.get(k)]
        if de or do:
            self.trace.write(json.dumps({"t": now, "expected": de, "observed": do}) + "\n")
        self.last_trace = (expected, observed)

    def write_status(self) -> None:
        status = {
            "t_mono": time.monotonic(), "ready": self.control is not None, "pid": os.getpid(),
            "bmp_up": self.conn is not None, "expected": self.n_expected, "observed": self.n_observed,
            "control_at": self.control_at,
            "active": {e.name: [[list(k), s.alerting] for k, s in e.keys.items() if s.alerting]
                       for e in self.engines},
            "pending": {e.name: sum(1 for s in e.keys.values() if s.bad_since is not None and not s.alerting)
                        for e in self.engines},
            "overflows": self.observer.overflows, **self.stats,
        }
        tmp = self.out / f".{self.name}.status.tmp"
        tmp.write_text(json.dumps(status))
        tmp.replace(self.out / f"{self.name}.status.json")

    def run(self) -> None:
        signal.signal(signal.SIGTERM, lambda *_: setattr(self, "running", False))
        signal.signal(signal.SIGINT, lambda *_: setattr(self, "running", False))
        coalesce_at = None
        next_resync = next_status = time.monotonic()
        self.log(f"started ({'sonic/ASIC_DB' if self.sonic else 'frr/netlink'}), vtep {self.cfg.local_vtep}")
        while self.running:
            now = time.monotonic()
            deadlines = [d for d in (e.next_deadline(now) for e in self.engines) if d is not None]
            timers = [next_resync, next_status, *deadlines]
            if coalesce_at is not None:
                timers.append(coalesce_at)
            rlist = [self.server, self.observer] + ([self.conn] if self.conn else [])
            readable, _, _ = select.select(rlist, [], [], max(0.0, min(timers) - now))
            dirty = False
            for r in readable:
                try:
                    if r is self.server:
                        self.accept()
                        dirty = self.control_dirty = True
                    elif r is self.observer:
                        n = self.observer.drain()
                        self.stats["data_events"] += n
                        if n:
                            dirty = self.control_dirty = True
                    elif r is self.conn:
                        if self.read_bmp():
                            dirty = self.control_dirty = True
                except Exception as exc:
                    self.stats["errors"] += 1
                    self.log(f"trigger error: {exc!r}")
                    if r is self.conn:
                        self.conn.close()
                        self.conn = None
            now = time.monotonic()
            if dirty and coalesce_at is None:
                coalesce_at = max(now + self.coalesce, self.last_control + self.min_control_interval)
            due = False
            if coalesce_at is not None and now >= coalesce_at:
                coalesce_at, due = None, True
            if now >= next_resync:
                next_resync, due, self.control_dirty = now + self.resync, True, True
            if any(now >= d for d in deadlines):
                due, self.control_dirty = True, True
            if due:
                self.evaluate()
            if now >= next_status:
                self.write_status()
                next_status = now + 0.25
        self.write_status()
        self.observer.close()
        self.bgpd.close()
        self.zebra.close()
        self.server.close()
        self.log("stopped")
