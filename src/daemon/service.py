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
import zlib
from typing import Dict, List, Optional

from .asic import AsicObserver
from .bmp import BMPStream
from .control import ASIC_KINDS, KERNEL_KINDS, derive_expected, read_control, read_local_config, vty_for
from .engine import ABSENT, Engine
from .kernel import KernelObserver, netns

BMP_PORT = 11019
MODES = ("full", "incremental")
DEFAULT_RESYNC = {"full": 2.0, "incremental": 30.0}
BMP_DOWN_RESYNC = 2.0  # incremental mode polls bgpd this often while it has no BMP session
# FRR sends the post-policy BMP message before best-path selection has run (which it
# delays by up to 50 ms). Incremental mode therefore reads bgpd once, BMP_SETTLE after
# the last message of a burst and at most BMP_MAX_WAIT after its first. Full mode reads
# at once and again after BMP_SETTLE.
BMP_SETTLE = 0.2
BMP_MAX_WAIT = 1.0
MIN_CONTROL_INTERVAL = {"full": 0.1, "incremental": 0.5}
RETRY = 0.5  # next attempt after a failed bgpd or data-plane read


def docker_inspect(container: str, fmt: str) -> str:
    return subprocess.run(["docker", "inspect", "-f", fmt, container], check=True,
                          capture_output=True, text=True).stdout.strip()


class LeafDaemon:
    """Verifies one leaf. Triggers: BMP messages, data-plane events, periodic resync and
    engine deadlines.

    full mode re-reads bgpd and the whole data plane on every evaluation.
    incremental mode re-reads bgpd only after a BMP message, on the periodic resync,
    and before raising an alert against control state older than the mismatch; it
    keeps the data plane in a cache updated from event contents. bgpd reads are
    spaced so that they take at most `control_budget` of wall-clock time."""

    def __init__(self, container: str, out_dir: pathlib.Path, engines: List[Engine], coalesce: float = 0.02,
                 resync: Optional[float] = None, min_control_interval: Optional[float] = None, port: int = BMP_PORT,
                 trace: bool = False, mode: str = "full", control_budget: float = 0.25) -> None:
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
        self.container = container
        self.name = container.split("-", 2)[-1]
        self.sonic = "sonic" in docker_inspect(container, "{{.Config.Image}}")
        self.pid = int(docker_inspect(container, "{{.State.Pid}}"))
        self.engines = engines
        self.mode, self.incremental = mode, mode == "incremental"
        self.coalesce = coalesce
        self.min_control_interval = MIN_CONTROL_INTERVAL[mode] if min_control_interval is None \
            else min_control_interval
        self.resync = DEFAULT_RESYNC[mode] if resync is None else resync
        self.control_budget = control_budget
        self.out = out_dir
        self.out.mkdir(parents=True, exist_ok=True)
        if self.sonic:
            ip = docker_inspect(container, "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}")
            self.observer = AsicObserver(ip, incremental=self.incremental)
        else:
            self.observer = KernelObserver(self.pid, incremental=self.incremental)
        self.bgpd, self.zebra = vty_for(self.pid, "bgpd"), vty_for(self.pid, "zebra")
        self.cfg = read_local_config(self.zebra)
        with netns(self.pid):
            self.server = socket.socket()
            self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server.bind(("127.0.0.1", port))
            self.server.listen(1)
        self.conn: Optional[socket.socket] = None
        self.stream = BMPStream()
        self.expected: Optional[Dict] = None
        self.control_dirty = True
        self.last_control = 0.0
        self.control_at = 0.0
        self.next_control_ok = 0.0
        self.settle_at: Optional[float] = None
        self.burst_started: Optional[float] = None
        self.vteps: set = set()
        self.alert_files = {e.name: open(self.out / f"{self.name}.{e.name}.alerts.jsonl", "a", buffering=1)
                            for e in engines}
        self.trace = open(self.out / f"{self.name}.trace.jsonl", "a", buffering=1) if trace else None
        self.last_trace = ({}, {})
        self.stats = {"evaluations": 0, "control_reads": 0, "confirm_reads": 0, "control_errors": 0,
                      "data_events": 0, "bmp_messages": 0, "eval_ms_total": 0.0, "eval_ms_max": 0.0,
                      "errors": 0, "periodic_resyncs": 0, "drift_checks": 0, "drift_keys": 0}
        self.n_expected = self.n_observed = 0
        self.summary: Dict = {"active": {}, "pending": {}}
        self.deadline: Optional[float] = None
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

    def on_bmp(self, now: float) -> None:
        """Schedule the bgpd read that follows a burst of BMP messages."""
        if not self.incremental:
            self.settle_at = now + BMP_SETTLE
            return
        if self.burst_started is None:
            self.burst_started = now
        self.settle_at = min(now + BMP_SETTLE, self.burst_started + BMP_MAX_WAIT)

    # -- verification ---------------------------------------------------
    def read_expected(self) -> bool:
        t0 = time.monotonic()
        try:
            control = read_control(self.bgpd)
        except Exception as exc:  # bgpd busy/restarting: do not judge with stale intent
            self.stats["control_errors"] += 1
            self.log(f"control read failed: {exc!r}")
            self.next_control_ok = t0 + 0.5
            return False
        kinds = ASIC_KINDS if self.sonic else KERNEL_KINDS
        expected = derive_expected(control, self.cfg, self.vteps)
        self.expected = {k: v for k, v in expected.items() if k[0] in kinds}
        self.control_at = time.monotonic()
        self.control_dirty = False
        self.last_control = t0
        duration = self.control_at - t0
        self.next_control_ok = t0 + max(self.min_control_interval, duration / self.control_budget)
        self.stats["control_reads"] += 1
        return True

    def confirm_needed(self, now: float) -> bool:
        """True if an engine may raise an alert now against control state that was not
        re-read since its debounce expired. Per engine, so that a confirmation read made
        for a shorter-debounce variant (fast) does not stand in for another variant's."""
        for e in self.engines:
            for st in e.keys.values():
                if st.alerting:
                    continue
                if st.bad_since is not None and now - st.bad_since >= e.debounce \
                        and self.control_at < st.bad_since + e.debounce:
                    return True
                if (e.liveness and st.empty_since is not None and now - st.empty_since >= e.t_empty
                        and (len(st.log) > 1 or st.log[-1][1] != ABSENT)
                        and self.control_at < now - e.debounce):
                    return True
        return False

    def drain_data(self) -> int:
        n = self.observer.drain()
        self.stats["data_events"] += n
        return n

    def evaluate(self) -> None:
        t0 = time.monotonic()
        if not self.incremental:
            if (self.control_dirty or self.expected is None) and not self.read_expected():
                self.deadline = t0 + RETRY
                return
        else:
            wanted = self.expected is None or (self.control_dirty and t0 >= self.next_control_ok)
            confirm = not wanted and self.confirm_needed(t0)
            if wanted or confirm:
                if self.read_expected():
                    self.stats["confirm_reads"] += confirm
                elif self.expected is None or self.confirm_needed(t0):  # never alert on stale intent
                    self.deadline = t0 + RETRY
                    return
        try:
            if self.incremental:  # changes that arrived while bgpd was being read
                self.drain_data()
            read_at = time.monotonic()
            observed = self.observer.read(self.cfg, self.vteps, self.expected.keys())
        except Exception as exc:
            self.stats["errors"] += 1
            self.log(f"data-plane read failed: {exc!r}")
            self.deadline = t0 + RETRY
            return
        now = time.monotonic()
        # A debounce can expire while the data plane is being read; rule (iv) still applies to it.
        # Decide as of `now`, after making sure no alert at `now` rests on older control state.
        if self.incremental and self.confirm_needed(now):
            if not self.read_expected():
                self.deadline = t0 + RETRY
                return
            self.stats["confirm_reads"] += 1
        for engine in self.engines:
            for rec in engine.step(self.expected, observed, now):
                rec["t_mono"] = time.monotonic()  # when the alert is actually raised or cleared
                rec["t_obs"] = read_at  # start of the data-plane read behind this record
                rec["t_wall"] = time.time()
                rec["leaf"] = self.name
                self.alert_files[engine.name].write(json.dumps(rec) + "\n")
        if self.trace:
            self.write_trace(self.expected, observed, now)
        ms = (time.monotonic() - t0) * 1000
        self.stats["evaluations"] += 1
        self.stats["eval_ms_total"] += ms
        self.stats["eval_ms_max"] = max(self.stats["eval_ms_max"], ms)
        self.n_expected, self.n_observed = len(self.expected), len(observed)
        self.summarize(now)

    def summarize(self, now: float) -> None:
        self.summary = {
            "active": {e.name: [[list(k), s.alerting] for k, s in e.keys.items() if s.alerting]
                       for e in self.engines},
            "pending": {e.name: sum(1 for s in e.keys.values() if s.bad_since is not None and not s.alerting)
                        for e in self.engines}}
        deadlines = [d for d in (e.next_deadline(now) for e in self.engines) if d is not None]
        self.deadline = min(deadlines) if deadlines else None

    def periodic_resync(self) -> None:
        """Incremental mode: re-read everything, and count cache entries that had drifted."""
        self.stats["periodic_resyncs"] += 1
        self.control_dirty, self.next_control_ok = True, 0.0
        obs = self.observer
        before = None
        try:
            obs.drain()
            if self.expected is not None and not obs.need_resync:
                before = obs.read(self.cfg, self.vteps, self.expected.keys())
            obs.resync()
            if before is not None:
                after = obs.read(self.cfg, self.vteps, self.expected.keys())
                if not select.select([obs], [], [], 0)[0]:  # nothing changed meanwhile
                    self.stats["drift_checks"] += 1
                    drift = [k for k in set(before) | set(after) if before.get(k) != after.get(k)]
                    if drift:
                        self.stats["drift_keys"] += len(drift)
                        self.log(f"cache drift: {drift[:5]}")
        except Exception as exc:
            self.stats["errors"] += 1
            self.log(f"resync failed: {exc!r}")
            obs.need_resync = True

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
            "t_mono": time.monotonic(), "ready": self.expected is not None, "pid": os.getpid(),
            "mode": self.mode, "cpu_s": time.process_time(),
            "bmp_up": self.conn is not None, "expected": self.n_expected, "observed": self.n_observed,
            "control_at": self.control_at, **self.summary,
            "overflows": self.observer.overflows, "resyncs": self.observer.resyncs, **self.stats,
        }
        tmp = self.out / f".{self.name}.status.tmp"
        tmp.write_text(json.dumps(status))
        tmp.replace(self.out / f"{self.name}.status.json")

    def run(self) -> None:
        signal.signal(signal.SIGTERM, lambda *_: setattr(self, "running", False))
        signal.signal(signal.SIGINT, lambda *_: setattr(self, "running", False))
        coalesce_at = None
        next_status = time.monotonic()
        next_resync = next_status
        if self.incremental:  # spread the leaves' periodic full reads over the period
            next_resync += self.resync * (zlib.crc32(self.name.encode()) % 997) / 997
        self.log(f"started ({self.mode}, {'sonic/ASIC_DB' if self.sonic else 'frr/netlink'}), "
                 f"vtep {self.cfg.local_vtep}")
        first = True
        while self.running:
            now = time.monotonic()
            timers = [next_resync, next_status]
            if self.deadline is not None:
                timers.append(self.deadline)
            if coalesce_at is not None:
                timers.append(coalesce_at)
            if self.incremental and self.control_dirty and coalesce_at is None:
                timers.append(self.next_control_ok)
            if self.settle_at is not None:
                timers.append(self.settle_at)
            rlist = [self.server, self.observer] + ([self.conn] if self.conn else [])
            readable, _, _ = select.select(rlist, [], [], max(0.0, min(timers) - now))
            dirty = False
            for r in readable:
                try:
                    if r is self.server:
                        self.accept()
                        dirty = self.control_dirty = True
                    elif r is self.observer:
                        if self.drain_data():
                            dirty = True
                            if not self.incremental:
                                self.control_dirty = True
                    elif r is self.conn:
                        if self.read_bmp():
                            self.on_bmp(time.monotonic())
                            if not self.incremental:
                                dirty = self.control_dirty = True
                except Exception as exc:
                    self.stats["errors"] += 1
                    self.log(f"trigger error: {exc!r}")
                    if r is self.conn:
                        self.conn.close()
                        self.conn = None
                    elif r is self.observer and hasattr(self.observer, "reconnect"):
                        self.observer.reconnect()
                        dirty = True
            now = time.monotonic()
            if dirty and coalesce_at is None:
                coalesce_at = now + self.coalesce
                if not self.incremental:
                    coalesce_at = max(coalesce_at, self.last_control + self.min_control_interval)
            due = first
            first = False
            if coalesce_at is not None and now >= coalesce_at:
                coalesce_at, due = None, True
            if now >= next_resync:
                next_resync, due = now + self.resync, True
                if self.incremental:
                    self.periodic_resync()
                else:
                    self.control_dirty = True
            if self.deadline is not None and now >= self.deadline:
                self.deadline, due = None, True
                if not self.incremental:
                    self.control_dirty = True
            if self.settle_at is not None and now >= self.settle_at:
                self.settle_at, self.burst_started, due, self.control_dirty = None, None, True, True
            if self.incremental:
                if self.conn is None and now - self.control_at >= BMP_DOWN_RESYNC:
                    self.control_dirty = True
                if self.control_dirty and now >= self.next_control_ok and coalesce_at is None:
                    due = True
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
