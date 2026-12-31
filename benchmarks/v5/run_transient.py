"""Short-lived faults: detection probability against fault duration d.

The daemon (all 8 leaves) and one per-leaf poller per period run concurrently and
see exactly the same trials (paired design). The harness only injects, reverts,
observes the data plane independently and records timestamps; all scoring is
offline in scripts/analyze_transient.py.

Classes (positive trials):
  tamper (FRR leaf): blackhole over a BGP prefix, host-MAC FDB rewritten to a
      wrong VTEP, route next hop rewritten; reverted after d.
  fib_stall: zebra (FRR leaf) or orchagent (SONiC leaf) SIGSTOPped while another
      leaf advertises a new prefix; SIGCONT d seconds after the target's bgpd has
      the route (so the mismatch lasts about d).
Controls (fib_stall only): the same advertisement, nothing stopped.

    python -m benchmarks.v5.run_transient --out results/transient --trials 20 --seed 1

Resumable: rerun the same command; trials already recorded as valid are skipped.
Each invocation writes detector logs to its own <out>/sessions/<id>/.
"""
from __future__ import annotations

import argparse
import ctypes
import json
import os
import random
import re
import signal
import socket
import struct
import subprocess
import sys
import time
import traceback
from functools import lru_cache
from pathlib import Path

from pyroute2 import IPRoute, NetlinkError

from src.daemon.control import vty_for
from src.daemon.kernel import netns
from .lab import (FRR, ROOT, SONIC, asic_db, gw_host, host_mac, leaf, nsjson, pid, sh, short, vtep, vtysh,
                  wait_for, wait_quiet, withdraw)
from .poller import Target
from .run_faults import reset_lab

DURATIONS = "0.2,0.4,0.7,1.0,1.5,2.0,3.0,5.0"
VARIANTS = "full,no_history,no_liveness,fast"
STALL_PREFIX = re.compile(r"ip route (10\.20([1-4])\.1\d\d\.0/24) \S+")


# ------------------------------------------------------------- netlink helpers
class LeafNet:
    """Netlink sockets inside an FRR leaf's network namespace (no process spawn per operation)."""

    def __init__(self, n: int) -> None:
        with netns(pid(leaf(n))):
            self.ipr = IPRoute()
            self.raw = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE)
            self.raw.bind((0, 0))
        self.links, self.tables = {}, {}
        for link in self.ipr.get_links():
            name, info = link.get("ifname"), link.get("linkinfo")
            self.links[name] = link["index"]
            if info and info.get("kind") == "vrf":
                self.tables[name] = info.get("data").get("vrf_table")
        self.seq = 0

    def lookup(self, vrf: str, address: str):
        """The kernel's forwarding decision: (matched prefix, gateway) or None."""
        try:
            r = self.ipr.route("get", dst=f"{address}/32", oif=self.links[vrf], flags=0x2000)[0]  # fibmatch
        except NetlinkError:
            return None
        return f"{r.get('dst')}/{r['dst_len']}", r.get("gateway")

    def fdb_entries(self, ifname: str, mac: str) -> list:
        """All VXLAN FDB entries of a MAC (full dump, ~50 ms on these leaves)."""
        idx = self.links[ifname]
        return [n for n in self.ipr.get_neighbours(family=socket.AF_BRIDGE)
                if n.get("ifindex") == idx and n.get("lladdr") == mac and n.get("dst")]

    def fdb_get(self, ifname: str, mac: str) -> list:
        """Destination(s) of the VXLAN 'self' entry via a single RTM_GETNEIGH (~1 ms)."""
        try:
            found = self.ipr.neigh("get", family=socket.AF_BRIDGE, ifindex=self.links[ifname], lladdr=mac,
                                   flags=2)  # NTF_SELF
        except NetlinkError:
            return []
        return [n.get("dst") for n in found]

    def replace_nhid(self, prefix: str, table: int, metric: int, proto: int, nhid: int) -> None:
        """RTM_NEWROUTE|REPLACE pointing back at zebra's nexthop object (pyroute2 lacks RTA_NH_ID)."""
        addr, plen = prefix.split("/")
        body = struct.pack("=BBBBBBBBI", socket.AF_INET, int(plen), 0, 0, 0, proto, 0, 1, 0)
        for rta, value in ((1, socket.inet_aton(addr)), (15, struct.pack("=I", table)),
                           (6, struct.pack("=I", metric)), (30, struct.pack("=I", nhid))):
            body += struct.pack("=HH", 4 + len(value), rta) + value + b"\0" * (-len(value) % 4)
        self.seq += 1
        self.raw.send(struct.pack("=IHHII", 16 + len(body), 24, 0x505, self.seq, 0) + body)
        err = struct.unpack("=i", self.raw.recv(4096)[16:20])[0]
        if err:
            raise OSError(-err, os.strerror(-err))


@lru_cache(maxsize=None)
def leaf_net(n: int) -> LeafNet:
    return LeafNet(n)


@lru_cache(maxsize=None)
def bgpd_vty(n: int):
    return vty_for(pid(leaf(n)), "bgpd")


def host_pid(container: str, comm: str) -> int:
    for line in sh(["docker", "top", container, "-eo", "pid,comm"]).stdout.split("\n")[1:]:
        fields = line.split()
        if len(fields) == 2 and fields[1] == comm:
            return int(fields[0])
    raise RuntimeError(f"{comm} not running in {container}")


def proc_state(p: int) -> str:
    return Path(f"/proc/{p}/stat").read_text().rsplit(")", 1)[1].split()[0]


# ------------------------------------------------------------- fault classes
class Fault:
    name = category = ""
    targets = FRR
    has_control = False

    def __init__(self, rng: random.Random, index: int) -> None:
        self.rng, self.index = rng, index
        self.n = rng.choice(self.targets)
        self.leaf = leaf(self.n)
        self.t = rng.randint(1, 4)
        self.vrf = f"Vrf_T{self.t}"
        self.m = rng.choice([x for x in FRR + SONIC if x != self.n])
        self.prefix = f"10.20{self.t}.{self.m}.0/24"
        self.affected: list = []
        self.params: dict = {}

    def wrong_vtep(self) -> str:
        x = self.rng.choice([i for i in FRR + SONIC if i not in (self.n, self.m)])
        self.params["written_vtep"] = vtep(x)
        return vtep(x)

    @staticmethod
    def probe(prefix: str) -> str:
        return prefix.rsplit(".", 1)[0] + ".1"


class Tamper(Fault):
    category = "tamper"

    def inject(self, positive: bool) -> dict:
        t0 = time.monotonic()
        self.apply()
        return {"t_inject": t0, "t_inject_done": time.monotonic(), "t_start": t0}

    def cleanup(self) -> None:
        if not self.ok():
            try:
                self.revert(True)
            except (NetlinkError, OSError):
                pass
        if not wait_for(self.ok, 15, 0.05):
            raise RuntimeError("data plane not restored")


class RouteTamper(Tamper):
    def prepare(self) -> bool:
        self.net = leaf_net(self.n)
        self.table = self.net.tables[self.vrf]
        self.affected = [["route", self.vrf, self.prefix]]
        self.params.update(remote=self.m, prefix=self.prefix)
        return self.ok()

    def ok(self) -> bool:
        return self.net.lookup(self.vrf, self.probe(self.prefix)) == (self.prefix, vtep(self.m))


class Blackhole(RouteTamper):
    name = "frr_blackhole"

    def apply(self):
        self.net.ipr.route("add", dst=self.prefix, table=self.table, type="blackhole", priority=1, proto=3)

    def revert(self, positive):
        # zebra withdrew its own route meanwhile and reinstalls it; the true end is observed.
        self.net.ipr.route("del", dst=self.prefix, table=self.table, type="blackhole", priority=1)


class NextHopRewrite(RouteTamper):
    name = "frr_nexthop_rewrite"

    def prepare(self):
        if not super().prepare():
            return False
        r = nsjson(self.leaf, "route", "show", self.prefix, "vrf", self.vrf)
        if len(r) != 1 or "nhid" not in r[0] or r[0].get("metric") != 20 or r[0].get("protocol") != "bgp":
            return False
        self.nhid = r[0]["nhid"]
        self.wrong = self.wrong_vtep()
        return True

    def apply(self):
        self.net.ipr.route("replace", dst=self.prefix, table=self.table, gateway=self.wrong,
                           oif=self.net.links[f"br400{self.t}"], flags=4, proto=186, priority=20)

    def revert(self, positive):
        try:
            self.net.replace_nhid(self.prefix, self.table, 20, 186, self.nhid)
        except OSError as exc:  # nexthop object gone: delete and let zebra reinstall
            self.params["revert_fallback"] = str(exc)
            self.net.ipr.route("del", dst=self.prefix, table=self.table, priority=20)


class FdbRewrite(Tamper):
    name = "frr_fdb_rewrite"

    def prepare(self):
        self.net, self.dev = leaf_net(self.n), f"vxlan100{self.t}"
        others = [x for x in FRR + SONIC if x != self.n]
        self.rng.shuffle(others)
        for m in others:  # first remote host whose MAC is currently installed
            entries = self.net.fdb_entries(self.dev, host_mac(m, self.t))
            if len(entries) == 1 and entries[0].get("dst") == vtep(m):
                break
        else:
            return False
        self.m, self.mac = m, host_mac(m, self.t)
        self.state, self.flags = entries[0]["state"], entries[0]["flags"]
        self.wrong = self.wrong_vtep()
        self.affected = [["fdb", 1000 + self.t, self.mac]]
        self.params.update(remote=m, mac=self.mac, vni=1000 + self.t)
        return True

    def write(self, ip: str) -> None:
        self.net.ipr.fdb("replace", ifindex=self.net.links[self.dev], lladdr=self.mac, dst=ip,
                         state=self.state, flags=self.flags)

    def apply(self):
        self.write(self.wrong)

    def revert(self, positive):
        self.write(vtep(self.m))

    def ok(self) -> bool:
        return self.net.fdb_get(self.dev, self.mac) == [vtep(self.m)]


class Stall(Fault):
    """A new prefix is advertised by `origin`; the target's FIB programmer is stopped (positive)."""
    category = "fib_stall"
    has_control = True
    stop_comms: tuple = ()

    def prepare(self):
        self.origin = self.rng.choice([x for x in FRR if x != self.n])
        self.prefix = f"10.20{self.t}.{100 + self.index % 100}.0/24"
        self.affected = [["route", self.vrf, self.prefix]]
        self.params.update(origin=self.origin, origin_vtep=vtep(self.origin), prefix=self.prefix)
        self.vty, self.adv, self.stopped = bgpd_vty(self.n), None, False
        self.pids = [host_pid(self.leaf, c) for c in self.stop_comms]
        return self.prepare_plane() and not self.bgp_has() and not self.present()

    def bgp_has(self) -> bool:
        doc = self.vty.json(f"show bgp vrf {self.vrf} ipv4 unicast {self.prefix} json")
        return any((p.get("bestpath") or {}).get("overall")
                   and any(n.get("ip") == vtep(self.origin) for n in p.get("nexthops", []))
                   for p in doc.get("paths", []))

    def inject(self, positive: bool) -> dict:
        times = {}
        if positive:
            self.stopped = True
            for p in self.pids:
                os.kill(p, signal.SIGSTOP)
            times["t_stop"] = time.monotonic()
            wait_for(lambda: all(proc_state(p) == "T" for p in self.pids), 2, 0.001)
            times["stopped_states"] = [proc_state(p) for p in self.pids]
        t0 = last_absent = time.monotonic()
        self.adv = subprocess.Popen(
            ["docker", "exec", leaf(self.origin), "vtysh", "-c", "conf t", "-c",
             f"ip route {self.prefix} {gw_host(self.origin, self.t)} vrf {self.vrf}"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        while True:
            q = time.monotonic()
            if self.bgp_has():
                return {**times, "t_inject": t0, "t_bgp_last_absent": last_absent, "t_start": time.monotonic()}
            last_absent = q
            if q > t0 + 15:
                raise RuntimeError("the advertisement never reached the target's bgpd")
            time.sleep(0.003)

    def revert(self, positive: bool) -> None:
        if self.stopped:
            for p in reversed(self.pids):
                os.kill(p, signal.SIGCONT)
            self.stopped = False

    def cleanup(self) -> None:
        self.revert(True)
        if self.adv is not None:
            self.adv.wait(timeout=30)
            wait_for(self.present, 10, 0.05)  # let the programmer finish before withdrawing
            withdraw(self.origin, self.t, self.prefix)
            if not wait_for(lambda: not self.bgp_has() and not self.present(), 30, 0.05):
                raise RuntimeError("advertised prefix not removed")


class ZebraStall(Stall):
    name = "frr_zebra_stall"
    stop_comms = ("watchfrr", "zebra")  # watchfrr would otherwise restart zebra

    def prepare_plane(self) -> bool:
        self.net = leaf_net(self.n)
        return True

    def present(self) -> bool:
        r = self.net.lookup(self.vrf, self.probe(self.prefix))
        return r is not None and r[0] == self.prefix

    def ok(self) -> bool:
        return self.net.lookup(self.vrf, self.probe(self.prefix)) == (self.prefix, vtep(self.origin))


class OrchStall(Stall):
    name = "sonic_orch_stall"
    targets = SONIC
    stop_comms = ("orchagent",)

    def prepare_plane(self) -> bool:
        self.db = asic_db(self.leaf)
        # ASIC_DB key of the new route = key of an existing route in the same VRF with another dest
        known = f'"dest":"10.20{self.t}.1.0/24"'
        keys = list(self.db.scan_iter(match=f"ASIC_STATE:SAI_OBJECT_TYPE_ROUTE_ENTRY:*{known}*", count=1000))
        if len(keys) != 1:
            return False
        self.key = keys[0].replace(known, f'"dest":"{self.prefix}"')
        return True

    def present(self) -> bool:
        return bool(self.db.exists(self.key))

    def ok(self) -> bool:
        nh = self.db.hget(self.key, "SAI_ROUTE_ENTRY_ATTR_NEXT_HOP_ID")
        if not nh:
            return False
        a = self.db.hgetall(f"ASIC_STATE:SAI_OBJECT_TYPE_NEXT_HOP:{nh}")
        return (a.get("SAI_NEXT_HOP_ATTR_TYPE") == "SAI_NEXT_HOP_TYPE_TUNNEL_ENCAP"
                and a.get("SAI_NEXT_HOP_ATTR_IP") == vtep(self.origin))


CLASSES = {c.name: c for c in (Blackhole, FdbRewrite, NextHopRewrite, ZebraStall, OrchStall)}


# ------------------------------------------------------------- observation
class Watch:
    """Samples the independent data-plane check and records every change as [t, ok]."""

    def __init__(self, ok) -> None:
        self.ok, self.changes = ok, []

    def sample(self) -> tuple:
        good = bool(self.ok())
        t = time.monotonic()
        if not self.changes or self.changes[-1][1] != good:
            self.changes.append([t, good])
        return good, t

    def until(self, deadline: float, interval: float = 0.003, margin: float = 0.008) -> None:
        guard = margin
        while time.monotonic() < deadline - guard:
            began = time.monotonic()
            self.sample()
            guard = max(margin, 2 * (time.monotonic() - began))  # no sample that could overrun
            time.sleep(max(0.0, min(interval, deadline - guard - time.monotonic())))
        while time.monotonic() < deadline:
            pass  # spin so that the revert is issued on time

    def until_ok(self, timeout: float):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            good, t = self.sample()
            if good:
                return t
            time.sleep(0.002)
        return None


def judge(positive: bool, changes: list, t_end: float) -> str:
    """Reason the trial is unusable ('' if valid), from the data-plane observations alone."""
    if not positive:
        return "" if any(good for _t, good in changes) else "data plane never converged"
    first_bad = next((t for t, good in changes if not good and t < t_end), None)
    if first_bad is None:
        return "mismatch never observed"
    if any(good and first_bad < t < t_end for t, good in changes):
        return "data plane healed before the revert"
    if not any(good and t >= t_end for t, good in changes):
        return "data plane not restored after the revert"
    return ""


# ------------------------------------------------------------- detectors
def die_with_parent() -> None:
    ctypes.CDLL(None).prctl(1, signal.SIGTERM)


def last_record(path: Path):
    if not path.exists():
        return None
    with path.open("rb") as f:
        f.seek(max(0, path.stat().st_size - 65536))
        lines = f.read().split(b"\n")
    for line in reversed(lines):
        try:
            return json.loads(line)
        except ValueError:
            continue
    return None


class Detectors:
    """Daemon plus one per-leaf poller per period, all writing into one session directory."""

    def __init__(self, session: Path, periods: list, variants: str, daemon_args: list) -> None:
        self.dir, self.periods = session, periods
        self.names = [short(n) for n in FRR + SONIC]
        session.mkdir(parents=True)
        self.commands = {"daemon": [sys.executable, "-m", "src.daemon", "--lab", "dpg5", "--all", "--out",
                                    str((session / "daemon").resolve()), "--variants", variants, *daemon_args]}
        for p in periods:
            self.commands[f"poller_p{p:g}"] = [
                sys.executable, "-m", "benchmarks.v5.poller", "--per-leaf", "--out",
                str((session / f"poller_p{p:g}").resolve()), "--period", f"{p:g}"]
        # The previous design (full re-reads) runs beside the incremental one on the same trials.
        self.commands["daemon_full"] = [sys.executable, "-m", "src.daemon", "--lab", "dpg5", "--all", "--out",
                                        str((session / "daemon_full").resolve()), "--mode", "full",
                                        "--variants", "full", "--bmp-port", "11020", "--trace"]
        self.procs = {
            name: subprocess.Popen(cmd, cwd=ROOT, stdout=(session / f"{name}.log").open("a"),
                                   stderr=subprocess.STDOUT, start_new_session=True,
                                   preexec_fn=die_with_parent)
            for name, cmd in self.commands.items()}
        self.snapshot = None
        self.last_heal = time.monotonic()

    def exited(self) -> list:
        return [name for name, p in self.procs.items() if p.poll() is not None]

    def status(self, name: str, daemon: str = "daemon") -> dict:
        f = self.dir / daemon / f"{name}.status.json"
        return json.loads(f.read_text()) if f.exists() else {}

    def poller_record(self, period: float, name: str):
        return last_record(self.dir / f"poller_p{period:g}" / f"{name}.jsonl")

    def covered(self, since: float, timeout: float) -> bool:
        """True once every poller has completed a read of every leaf that began after `since`."""
        def done():
            return all((r := self.poller_record(p, n)) and r["start"] > since
                       for p in self.periods for n in self.names)
        return wait_for(done, timeout, 0.2)

    def dirty(self) -> list:
        """Reasons why the lab is not healthy and alert free (empty list = healthy)."""
        reasons = [f"{name} exited" for name in self.exited()]
        now = time.monotonic()
        for name in self.names:
            full = self.status(name, "daemon_full")
            if not full.get("ready") or full["t_mono"] < max(self.last_heal, now - 5) or any(
                    full["active"].values()) or any(full["pending"].values()):
                reasons.append(f"{name}: full-mode daemon not clean")
                continue
            st = self.status(name)
            if not st.get("ready") or st["t_mono"] < max(self.last_heal, now - 2):
                reasons.append(f"{name}: daemon status stale/not ready")
                continue
            for v, active in st["active"].items():
                if active:
                    reasons.append(f"{name}/{v}: {active[:3]}")
            if any(st["pending"].values()):
                reasons.append(f"{name}: pending {st['pending']}")
            for p in self.periods:
                r = self.poller_record(p, name)
                if not r or r["done"] < now - 2 * p - 30:
                    reasons.append(f"{name}: poller {p:g}s not progressing")
        if not reasons:
            if self.snapshot is None:  # independent one-shot read by the harness itself
                self.snapshot = [Target(n) for n in FRR + SONIC]
                for t in self.snapshot:
                    t.unsubscribe()
            for t in self.snapshot:
                try:
                    bad = t.poll()
                except Exception as exc:
                    bad = [repr(exc)]
                if bad:
                    reasons.append(f"snapshot/{t.name}: {bad[:3]}")
        return reasons

    def wait_healthy(self, timeout: float = 60.0) -> list:
        since = time.monotonic()
        while True:
            reasons = self.dirty()
            if not reasons or time.monotonic() - since > timeout:
                return reasons
            time.sleep(0.25)

    def stop(self) -> None:
        for p in self.procs.values():
            if p.poll() is None:
                p.send_signal(signal.SIGTERM)
        for p in self.procs.values():
            try:
                p.wait(timeout=40)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid, signal.SIGKILL)


# ------------------------------------------------------------- trials
def build_plan(classes: list, durations: list, trials: int, controls: int, seed: int) -> list:
    plan = []
    for name in classes:
        for d in durations:
            plan += [(name, True, d, k) for k in range(trials)]
            if CLASSES[name].has_control:
                plan += [(name, False, d, k) for k in range(controls)]
    random.Random(seed).shuffle(plan)
    return [{"trial_id": f"{c}/{'pos' if pos else 'ctl'}/d{d:g}/{k}", "class": c, "positive": pos, "d": d,
             "rep": k, "index": i} for i, (c, pos, d, k) in enumerate(plan)]


def read_jsonl(path: Path) -> list:
    rows = []
    for line in path.read_text().splitlines() if path.exists() else []:
        try:
            rows.append(json.loads(line))
        except ValueError:
            pass  # torn last line of an interrupted run
    return rows


def run_trial(det: Detectors, spec: dict, args) -> dict:
    rng = random.Random(f"{args.seed}/{spec['trial_id']}")
    cls, positive, d = CLASSES[spec["class"]], spec["positive"], spec["d"]
    fault = cls(rng, spec["index"])
    rec = {**spec, "category": cls.category, "seed": args.seed, "session": det.dir.name,
           "leaf": short(fault.n), "valid": False}
    injected = False
    try:
        if not fault.prepare():
            rec["exclusion"] = "prepare failed"
            return rec
        rec["load_before"] = wait_quiet(60)
        dirty = det.wait_healthy()
        if dirty:
            rec.update(exclusion="baseline not healthy", dirty=dirty[:10])
            return rec
        rec["t_healthy"] = time.monotonic()
        rec["jitter_s"] = rng.uniform(0, args.jitter)  # makes every poller's phase random
        time.sleep(rec["jitter_s"])
        rec.update(loadavg=os.getloadavg()[0], t_wall=time.time())
        watch = Watch(fault.ok)
        rec["changes"] = watch.changes
        injected = True
        rec.update(fault.inject(positive))
        watch.until(rec["t_start"] + d)
        rec["t_end"] = time.monotonic()
        fault.revert(positive)
        rec["t_end_done"] = time.monotonic()
        if positive:
            rec["t_fixed"] = watch.until_ok(20)
        else:  # a control converges right after t_start, usually long before t_end
            rec["t_fixed"] = next((t for t, good in watch.changes if good), None) or watch.until_ok(20)
        watch.until(max(rec["t_end"], rec["t_fixed"] or time.monotonic()) + args.post)
        rec["t_window_end"] = time.monotonic()
        reason = judge(positive, watch.changes, rec["t_end"])
        statuses = [det.status(name) for name in det.names]
        rec["daemon_status_age_s"] = time.monotonic() - det.status(rec["leaf"]).get("t_mono", 0)
        if all("cpu_s" in s for s in statuses):
            rec["daemon_cpu_s"] = sum(s["cpu_s"] for s in statuses)  # cumulative, 8 sidecars
        if det.exited():
            reason = f"detector exited: {det.exited()}"
        rec.update(valid=not reason, exclusion=reason)
    except Exception as exc:
        rec.update(exclusion=f"harness error: {exc!r}", trace=traceback.format_exc()[-1500:])
    finally:
        rec["params"], rec["affected"] = fault.params, fault.affected
        if injected:
            try:
                fault.cleanup()
            except Exception as exc:
                rec["heal_error"] = repr(exc)
                reset_lab()
        rec["t_healed"] = time.monotonic()
        det.last_heal = rec["t_healed"]
    return rec


def sweep() -> None:
    """Remove leftovers of an interrupted run (stopped processes, test routes)."""
    reset_lab()
    for n in FRR:
        for line in vtysh(leaf(n), "show running-config").splitlines():
            m = STALL_PREFIX.search(line)
            if m:
                withdraw(n, int(m.group(2)), m.group(1))
                print(f"swept leftover static route {m.group(1)} on {short(n)}", flush=True)
        for t in (1, 2, 3, 4):
            for r in nsjson(leaf(n), "route", "show", "vrf", f"Vrf_T{t}", "type", "blackhole"):
                if r.get("metric") == 1:
                    sh(["nsenter", "-t", str(pid(leaf(n))), "-n", "ip", "route", "del", "blackhole", r["dst"],
                        "vrf", f"Vrf_T{t}", "metric", "1"])
                    print(f"swept leftover blackhole {r['dst']} on {short(n)}", flush=True)


def other_detectors() -> list:
    found = []
    for p in Path("/proc").iterdir():
        if p.name.isdigit() and int(p.name) != os.getpid():
            try:
                argv = (p / "cmdline").read_bytes().split(b"\0")
            except OSError:
                continue
            if argv[1:3] in ([b"-m", b"src.daemon"], [b"-m", b"benchmarks.v5.poller"]):
                found.append(int(p.name))
    return found


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--trials", type=int, default=20, help="positive trials per class and duration")
    ap.add_argument("--control-trials", type=int, help="per stall class and duration (default: --trials)")
    ap.add_argument("--durations", default=DURATIONS)
    ap.add_argument("--classes", default=",".join(CLASSES))
    ap.add_argument("--periods", default="1,2,10", help="poller periods (s)")
    ap.add_argument("--variants", default=VARIANTS, help="daemon decision variants")
    ap.add_argument("--daemon-mode", choices=("full", "incremental"), default="incremental",
                    help="passed to the daemon as --mode")
    ap.add_argument("--daemon-arg", action="append", default=[])
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--jitter", type=float, default=10.0, help="random start delay U[0,jitter) s")
    ap.add_argument("--post", type=float, default=3.0, help="observation after the data plane is correct")
    ap.add_argument("--max-trials", type=int, help="stop after this many new trials (resume later)")
    args = ap.parse_args()
    durations = [float(x) for x in args.durations.split(",")]
    periods = [float(x) for x in args.periods.split(",")]
    classes = args.classes.split(",")
    controls = args.trials if args.control_trials is None else args.control_trials
    daemon_args = ["--mode", args.daemon_mode, "--trace", *args.daemon_arg]
    args.out.mkdir(parents=True, exist_ok=True)

    fixed = {"seed": args.seed, "jitter_s": args.jitter, "post_s": args.post, "periods_s": periods,
             "variants": args.variants, "daemon_args": daemon_args}
    meta_path = args.out / "run_meta.json"
    if meta_path.exists():
        old = json.loads(meta_path.read_text())
        changed = [k for k, v in fixed.items() if old.get(k) != v]
        if changed:
            ap.error(f"{meta_path} was written with different {changed}; use another --out")
    plan = build_plan(classes, durations, args.trials, controls, args.seed)
    meta_path.write_text(json.dumps({**fixed, "classes": classes, "durations_s": durations,
                                     "trials": args.trials, "control_trials": controls,
                                     "planned": len(plan)}, indent=1))
    trials_path = args.out / "trials.jsonl"
    done = {r["trial_id"] for r in read_jsonl(trials_path) if r.get("valid")}
    todo = [s for s in plan if s["trial_id"] not in done][:args.max_trials]
    print(f"{len(plan)} trials planned, {len(done)} valid already, running {len(todo)}", flush=True)
    if not todo:
        return
    others = other_detectors()
    if others:
        sys.exit(f"another daemon/poller is already running (pids {others})")

    def interrupt(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, interrupt)
    sweep()
    session = args.out / "sessions" / f"{time.strftime('%Y%m%dT%H%M%S')}-{os.getpid()}"
    det = Detectors(session, periods, args.variants, daemon_args)
    out = None
    try:
        git = sh(["git", "-C", str(ROOT), "rev-parse", "HEAD"], check=False).stdout.strip()
        changes = sh(["git", "-C", str(ROOT), "status", "--porcelain"], check=False).stdout.splitlines()
        (session / "session.json").write_text(json.dumps(
            {"argv": sys.argv, "git": git, "uncommitted": changes, "commands": det.commands,
             "started_wall": time.time(), "nproc": os.cpu_count(), "loadavg": os.getloadavg()}, indent=1))
        if not det.covered(det.last_heal, 180):
            raise RuntimeError("pollers did not start")
        time.sleep(5)
        torn = trials_path.exists() and trials_path.stat().st_size and not trials_path.read_bytes().endswith(b"\n")
        out = trials_path.open("a", buffering=1)
        if torn:
            out.write("\n")
        unhealthy, started = 0, time.monotonic()
        for i, spec in enumerate(todo):
            rec = run_trial(det, spec, args)
            out.write(json.dumps(rec, default=str) + "\n")
            true_d = rec["t_fixed"] - rec["t_start"] if rec.get("t_fixed") else None
            eta = (time.monotonic() - started) / (i + 1) * (len(todo) - i - 1)
            print(f"{i + 1}/{len(todo)} {rec['trial_id']} {rec['leaf']} valid={rec['valid']} "
                  f"true_d={true_d and round(true_d, 3)} {rec.get('exclusion', '')} eta={eta / 60:.0f}min",
                  flush=True)
            if det.exited():
                raise RuntimeError(f"detector exited: {det.exited()}")
            unhealthy = unhealthy + 1 if rec.get("exclusion") == "baseline not healthy" else 0
            if unhealthy >= 3 or ("heal_error" in rec and det.wait_healthy()):
                raise RuntimeError("the fabric does not return to a healthy state; fix it and resume")
    finally:
        try:
            sweep()
            if not det.exited() and not det.covered(time.monotonic(), max(periods) + 30):
                print("warning: a poller did not complete a read after the last trial", flush=True)
        finally:
            det.stop()
            if out:
                out.close()


if __name__ == "__main__":
    main()
