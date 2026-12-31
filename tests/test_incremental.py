"""Incremental mode: the cached tables must always compose to what a full dump composes.
Run: .venv/bin/python -m pytest tests -q   (needs root: temporary network namespace)"""
import io
import os
import subprocess
import time
import uuid

import pytest

from src.daemon import asic, control
from src.daemon.engine import Engine
from src.daemon.kernel import KernelObserver, KernelTables
from src.daemon.service import LeafDaemon

SETUP = """
ip link add Vrf_T1 type vrf table 1001 && ip link set Vrf_T1 up
ip link add br4001 type bridge && ip link set br4001 master Vrf_T1 up
ip link add vxlan5001 type vxlan id 5001 dstport 4789 local 127.0.0.2 nolearning
ip link set vxlan5001 master br4001 up
ip link add br101 type bridge && ip link set br101 up
ip link add vxlan1001 type vxlan id 1001 dstport 4789 local 127.0.0.2 nolearning
ip link set vxlan1001 master br101 up
ip link add p1 type dummy && ip link set p1 master br101 up
ip link add u0 type dummy && ip link set u0 up && ip addr add 10.0.1.1/24 dev u0
ip nexthop add id 7 via 10.255.0.12 dev br4001 onlink
ip route add 10.201.2.0/24 vrf Vrf_T1 nhid 7 proto bgp metric 20
ip route add 10.201.3.0/24 vrf Vrf_T1 via 10.255.0.12 dev br4001 onlink proto bgp metric 20
ip route add 10.255.0.12/32 proto bgp metric 20 nexthop via 10.0.1.2 dev u0 nexthop via 10.0.1.3 dev u0
ip neigh add 10.255.0.12 lladdr 02:00:00:00:00:12 dev br4001 nud noarp extern_learn
bridge fdb add 02:00:00:00:00:12 dev vxlan5001 dst 10.255.0.12 self extern_learn
bridge fdb add 02:aa:00:00:00:02 dev vxlan1001 dst 10.255.0.12 self extern_learn
bridge fdb add 00:00:00:00:00:00 dev vxlan1001 dst 10.255.0.12 self extern_learn
"""

# Each change is applied in turn; several are silent in netlink (see kernel.py).
CHANGES = [
    "ip route replace blackhole 10.201.3.0/24 vrf Vrf_T1 metric 20",
    "ip route replace 10.201.3.0/24 vrf Vrf_T1 via 10.255.0.13 dev br4001 onlink proto bgp metric 20",
    "ip nexthop replace id 7 via 10.255.0.13 dev br4001 onlink",
    "bridge fdb replace 02:aa:00:00:00:02 dev vxlan1001 dst 10.255.0.13 self extern_learn",
    "bridge fdb append 00:00:00:00:00:00 dev vxlan1001 dst 10.255.0.13 self extern_learn",
    "bridge fdb add 02:aa:00:00:00:02 dev p1 master static",
    "ip neigh replace 10.255.0.12 lladdr 02:00:00:00:00:99 dev br4001 nud noarp extern_learn",
    "ip route replace 10.255.0.12/32 proto bgp metric 20 via 10.0.1.2 dev u0",
    "ip neigh del 10.255.0.12 dev br4001",
    "ip nexthop del id 7",
    "bridge fdb del 00:00:00:00:00:00 dev vxlan1001 dst 10.255.0.13 self",
    "ip link set u0 down",
    "ip link set u0 up",
    "ip link del vxlan1001",
]

KEYS = {("route", "Vrf_T1", "10.201.2.0/24"), ("route", "Vrf_T1", "10.201.3.0/24"),
        ("fdb", 1001, "02:aa:00:00:00:02"), ("underlay", "10.255.0.12")}


@pytest.mark.skipif(os.geteuid() != 0, reason="needs root for netns")
def test_incremental_kernel_tables_match_full_dump_after_every_change():
    ns = f"dpgtest{uuid.uuid4().hex[:6]}"
    subprocess.run(["ip", "netns", "add", ns], check=True)
    holder = None
    try:
        subprocess.run(["ip", "netns", "exec", ns, "sh", "-ec", SETUP], check=True)
        holder = subprocess.Popen(["ip", "netns", "exec", ns, "sleep", "60"])
        time.sleep(0.2)
        obs = KernelObserver(holder.pid, incremental=True)
        cfg = control.LocalConfig("127.0.0.2", {5001: "Vrf_T1"}, {1001})
        vteps = {"10.255.0.12"}
        seen = obs.read(cfg, vteps, KEYS)
        assert seen[("route", "Vrf_T1", "10.201.2.0/24")][0] == "vxlan"
        for change in CHANGES:
            subprocess.run(["ip", "netns", "exec", ns, "sh", "-ec", change], check=True)
            time.sleep(0.2)
            events = obs.drain()
            got = obs.read(cfg, vteps, KEYS)
            truth = KernelTables.dump(obs.ipr).compose(cfg, vteps, KEYS)
            assert got == truth, change
            if got != seen:
                assert events > 0, f"observed state changed without a trigger: {change}"
            seen = got
        obs.close()
    finally:
        if holder:
            holder.kill()
            holder.wait()
        subprocess.run(["ip", "netns", "del", ns], check=False)


class FakeRedis:
    def __init__(self, data):
        self.data = data

    def pipeline(self, transaction=False):
        db, keys = self.data, []

        class Pipe:
            def hgetall(self, key):
                keys.append(key)

            def execute(self):
                return [dict(db.get(k, {})) for k in keys]

        return Pipe()


def test_incremental_asic_refresh_applies_create_change_and_delete():
    prefix = "ASIC_STATE:SAI_OBJECT_TYPE_ROUTE_ENTRY:"
    obs = asic.AsicObserver.__new__(asic.AsicObserver)
    obs.db = FakeRedis({prefix + "new": {"a": "1"}, prefix + "kept": {"a": "2"}})
    obs.cache = {t: {} for t in asic.TYPES}
    obs.cache["ROUTE_ENTRY"] = {"kept": {"a": "2"}, "gone": {"a": "3"}}
    obs.need_resync = False
    obs.dirty = {prefix + "new", prefix + "kept", prefix + "gone"}
    assert obs.refresh() == 2  # "kept" was re-notified but did not change
    assert obs.cache["ROUTE_ENTRY"] == {"new": {"a": "1"}, "kept": {"a": "2"}}
    assert not obs.dirty


def test_alert_against_control_state_older_than_the_mismatch_needs_a_fresh_read():
    key = ("route", "Vrf_T1", "10.201.2.0/24")
    old, new = ("vxlan", "10.255.0.12", "aa", 5001), ("vxlan", "10.255.0.13", "bb", 5001)
    daemon = LeafDaemon.__new__(LeafDaemon)
    daemon.engines = [Engine(1.0, 0.5, 3.0)]
    engine = daemon.engines[0]
    daemon.control_at = 0.0
    engine.step({key: frozenset({old})}, {key: old}, 0.0)
    engine.step({key: frozenset({old})}, {key: new}, 5.0)  # data moved, control not re-read
    assert not daemon.confirm_needed(5.4)  # debounce not over
    assert daemon.confirm_needed(5.5)
    daemon.control_at = 5.6  # re-read after the mismatch began
    assert not daemon.confirm_needed(5.7)


def test_fast_variants_confirmation_read_does_not_serve_the_full_variant():
    key = ("route", "Vrf_T1", "10.201.2.0/24")
    old, new = ("vxlan", "10.255.0.12", "aa", 5001), ("vxlan", "10.255.0.13", "bb", 5001)
    daemon = LeafDaemon.__new__(LeafDaemon)
    daemon.engines = [Engine(1.0, 0.5, 3.0, name="full"),
                      Engine(1.0, 0.1, 3.0, history=False, name="fast")]
    for engine in daemon.engines:
        engine.step({key: frozenset({old})}, {key: old}, 0.0)
        engine.step({key: frozenset({old})}, {key: new}, 5.0)
    daemon.control_at = 5.15  # confirmation read for fast, made before full's debounce expired
    assert daemon.confirm_needed(5.5)


def test_debounce_expiring_during_the_data_read_still_reads_control_first():
    """The route was withdrawn and the data plane followed, but the daemon's expectation is stale:
    an alert whose debounce expires while the data plane is read must not be raised from it."""
    key = ("route", "Vrf_T1", "10.201.2.0/24")
    old = ("vxlan", "10.255.0.12", "aa", 5001)
    daemon = LeafDaemon.__new__(LeafDaemon)
    daemon.engines = [Engine(0.0, 0.05, 3.0)]
    daemon.incremental, daemon.control_dirty, daemon.next_control_ok = True, False, 0.0
    daemon.expected, daemon.trace, daemon.deadline = {key: frozenset({old})}, None, None
    daemon.stats = {"confirm_reads": 0, "evaluations": 0, "eval_ms_total": 0.0, "eval_ms_max": 0.0, "errors": 0}
    daemon.alert_files = {"full": io.StringIO()}
    daemon.cfg, daemon.vteps, daemon.name = None, set(), "leaf"
    daemon.drain_data = lambda: 0

    class Observer:
        def read(self, *_):
            time.sleep(0.1)  # the debounce expires during this read
            return {}

    def read_expected():
        daemon.control_at, daemon.expected = time.monotonic(), {}  # fresh intent: route withdrawn
        return True

    daemon.observer, daemon.read_expected = Observer(), read_expected
    start = time.monotonic()
    daemon.engines[0].step(daemon.expected, {}, start - 0.02)  # mismatch begins; debounce not over
    daemon.control_at = start - 0.03
    daemon.evaluate()
    assert daemon.alert_files["full"].getvalue() == ""
    assert daemon.stats["confirm_reads"] == 1


def test_bmp_burst_schedules_one_read_after_it_goes_quiet_but_not_later_than_the_bound():
    daemon = LeafDaemon.__new__(LeafDaemon)
    daemon.incremental, daemon.burst_started, daemon.settle_at = True, None, None
    daemon.on_bmp(10.0)
    daemon.on_bmp(10.1)
    assert daemon.settle_at == pytest.approx(10.3)  # trailing edge of the burst
    for t in (10.25, 10.4, 10.55, 10.7, 10.85, 10.99):
        daemon.on_bmp(t)
    assert daemon.settle_at == pytest.approx(11.0)  # a long burst is still read within 1 s
