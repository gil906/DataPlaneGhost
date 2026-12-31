"""Observed forwarding state of a Linux (FRR) leaf, read over RTNETLINK inside its netns.

Two ways to keep the tables current, sharing one composition step:

* full        -- every read dumps all tables (event sockets only say "changed").
* incremental -- tables are cached and updated from the notification contents.
  Linux changes some state without per-entry notifications: deleting a nexthop
  object or taking a link down removes routes silently, and replacing an FDB
  entry reports no deletion of the old one (scripts/netlink_probe.py). So link,
  address and nexthop-deletion events force a full dump, bridge-FDB events
  re-dump the FDB, and the daemon dumps everything periodically.
"""
from __future__ import annotations

import os
import socket
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Dict, Iterable, Optional, Set, Tuple

from pyroute2 import IPRoute
from pyroute2.netlink.rtnl.marshal import MarshalRtnl

from .control import LocalConfig

NETLINK_ROUTE = 0
SOL_NETLINK = 270
NETLINK_ADD_MEMBERSHIP = 1
# link, neighbour (incl. bridge FDB), ipv4 ifaddr, ipv4 route, nexthop objects
EVENT_GROUPS = (1, 3, 5, 7, 32)
NTF_EXT_LEARNED = 0x10
RTN_BLACKHOLE, RTN_UNREACHABLE, RTN_PROHIBIT = 6, 7, 8
RTPROT_BGP = 186
RTM_NEWLINK, RTM_DELLINK = 16, 17
RTM_NEWADDR, RTM_DELADDR = 20, 21
RTM_NEWROUTE, RTM_DELROUTE = 24, 25
RTM_NEWNEIGH, RTM_DELNEIGH = 28, 29
RTM_DELNEXTHOP = 105
AF_BRIDGE = 7


@contextmanager
def netns(pid: int):
    """Temporarily enter the network namespace of `pid` (sockets created inside stay there)."""
    if not pid:
        yield
        return
    own = os.open("/proc/thread-self/ns/net", os.O_RDONLY)
    target = os.open(f"/proc/{pid}/ns/net", os.O_RDONLY)
    try:
        os.setns(target, os.CLONE_NEWNET)
        yield
    finally:
        os.setns(own, os.CLONE_NEWNET)
        os.close(own)
        os.close(target)


def link_entry(msg) -> Tuple[int, tuple]:
    info = msg.get("linkinfo")
    kind = info.get("kind") if info else None
    data = info.get("data") if info else None
    value = None
    if kind == "vrf" and data is not None:
        value = data.get("vrf_table")
    elif kind == "vxlan" and data is not None:
        value = data.get("vxlan_id")
    return msg["index"], (msg.get("ifname"), msg.get("master"), kind, value, msg.get("operstate"))


def neigh_entry(msg) -> Tuple[tuple, tuple]:
    return (msg.get("ifindex"), msg.get("dst")), (msg.get("lladdr"), msg.get("flags") or 0)


def fdb_entry(msg) -> tuple:
    return (msg.get("ifindex"), (msg.get("lladdr") or "").lower(), msg.get("dst"), msg.get("master"),
            msg.get("vlan"))


def route_entry(msg) -> Tuple[tuple, tuple]:
    dst, plen = msg.get("dst"), msg.get("dst_len")
    multipath = msg.get("multipath")
    if multipath:
        hops = tuple((h.get("gateway"), h.get("oif")) for h in multipath)
    else:
        hops = ((msg.get("gateway"), msg.get("oif")),)
    key = (msg.get("table"), dst, plen, msg.get("priority") or 0, msg.get("tos") or 0)
    return key, (msg.get("type"), msg.get("proto"), hops)


@dataclass
class KernelTables:
    links: Dict[int, tuple] = field(default_factory=dict)
    neigh: Dict[tuple, tuple] = field(default_factory=dict)
    fdb: Set[tuple] = field(default_factory=set)
    routes: Dict[tuple, tuple] = field(default_factory=dict)

    @classmethod
    def dump(cls, ipr: IPRoute) -> "KernelTables":
        t = cls()
        t.links = dict(link_entry(m) for m in ipr.get_links())
        t.neigh = dict(neigh_entry(m) for m in ipr.get_neighbours(family=socket.AF_INET) if m.get("dst"))
        t.dump_fdb(ipr)
        for m in ipr.get_routes(family=socket.AF_INET):
            key, value = route_entry(m)
            t.routes.setdefault(key, value)
        return t

    def dump_fdb(self, ipr: IPRoute) -> None:
        self.fdb = {fdb_entry(m) for m in ipr.get_neighbours(family=socket.AF_BRIDGE)}

    def apply(self, msg) -> str:
        """Fold one notification into the cache. Returns "" (nothing relevant changed),
        "changed", "fdb" (bridge table must be re-dumped) or "resync" (dump everything)."""
        mtype = msg["header"]["type"]
        if mtype in (RTM_NEWNEIGH, RTM_DELNEIGH):
            if msg["family"] == AF_BRIDGE:
                return "fdb"
            if msg["family"] != socket.AF_INET or not msg.get("dst"):
                return ""
            key, value = neigh_entry(msg)
            old = self.neigh.get(key)
            if mtype == RTM_DELNEIGH:
                self.neigh.pop(key, None)
                return "changed" if old and old[0] else ""
            self.neigh[key] = value
            # NUD state changes (REACHABLE <-> STALE) do not change what is observed.
            sig = lambda v: (v[0], v[1] & NTF_EXT_LEARNED) if v and v[0] else None
            return "changed" if sig(old) != sig(value) else ""
        if mtype in (RTM_NEWROUTE, RTM_DELROUTE):
            if msg["family"] != socket.AF_INET:
                return ""
            key, value = route_entry(msg)
            if key[0] == 255:  # local table is never observed
                return ""
            if mtype == RTM_DELROUTE:
                return "changed" if self.routes.pop(key, None) is not None else ""
            if self.routes.get(key) == value:
                return ""
            self.routes[key] = value
            return "changed"
        if mtype in (RTM_NEWLINK, RTM_DELLINK):
            if msg.get("family") == AF_BRIDGE:
                return "fdb"
            index, value = link_entry(msg)
            if mtype == RTM_NEWLINK and self.links.get(index) == value:
                return ""
            return "resync"
        if mtype in (RTM_NEWADDR, RTM_DELADDR, RTM_DELNEXTHOP):
            return "resync"
        return ""  # RTM_NEWNEXTHOP: replaced nexthops are re-announced as route changes

    def compose(self, cfg: LocalConfig, vteps: Set[str], expected_keys: Iterable[tuple]) -> Dict[tuple, tuple]:
        names, vrf_table, vxlan, bridge_master = {}, {}, {}, {}
        for idx, (name, master, kind, value, _oper) in self.links.items():
            names[idx] = name
            if kind == "vrf" and value is not None:
                vrf_table[value] = name
            elif kind == "vxlan" and value is not None:
                vxlan[idx] = (value, master)
            if master:
                bridge_master[idx] = master
        svi_vni = {br: vni for _vx, (vni, br) in vxlan.items() if br}
        l3_svi = {br: v for br, v in svi_vni.items() if v in cfg.l3vni_to_vrf}
        l2_svi = {br: v for br, v in svi_vni.items() if v in cfg.l2vnis}
        vxlan_of_vni = {vni: idx for idx, (vni, _br) in vxlan.items()}
        expected_keys = set(expected_keys)
        obs: Dict[tuple, tuple] = {}

        fdb_self: Dict[Tuple[int, str], Set[str]] = {}
        fdb_master: Dict[Tuple[int, str], int] = {}
        for port, mac, dst, master, _vlan in self.fdb:
            if dst and port in vxlan:
                fdb_self.setdefault((port, mac), set()).add(dst)
            elif master:
                if master in l2_svi:
                    vni = l2_svi[master]
                    if port != vxlan_of_vni.get(vni) and ("fdb", vni, mac) in expected_keys:
                        fdb_master[(vni, mac)] = port

        for (port, mac), dsts in fdb_self.items():
            vni = vxlan[port][0]
            if vni not in cfg.l2vnis:
                continue
            if mac == "00:00:00:00:00:00":
                for d in dsts:
                    obs[("flood", vni, d)] = ("present",)
            else:
                obs[("fdb", vni, mac)] = ("vtep", ",".join(sorted(dsts)))
        for (vni, mac), port in fdb_master.items():
            obs[("fdb", vni, mac)] = ("local", names.get(port, str(port)))

        for (ifidx, ip), (lladdr, flags) in self.neigh.items():
            if ifidx in l3_svi and flags & NTF_EXT_LEARNED and lladdr:
                obs[("rmac", l3_svi[ifidx], ip)] = ("mac", lladdr.lower())
            elif ifidx in l2_svi and lladdr:
                key = ("neigh", l2_svi[ifidx], ip)
                if flags & NTF_EXT_LEARNED or key in expected_keys:
                    obs[key] = ("mac", lladdr.lower())

        best: Dict[tuple, Tuple[int, tuple]] = {}
        for (table, dst, plen, prio, _tos), (rtype, proto, hops) in self.routes.items():
            if table in vrf_table:
                if rtype in (2, 3) or (dst is None and prio >= 4000000000):
                    continue
                key = ("route", vrf_table[table], f"{dst or '0.0.0.0'}/{plen}")
                via_l3 = any(oif in l3_svi for _g, oif in hops)
                if not (via_l3 or proto == RTPROT_BGP or key in expected_keys):
                    continue
                if rtype in (RTN_BLACKHOLE, RTN_UNREACHABLE, RTN_PROHIBIT):
                    value: tuple = ("drop",)
                elif len(hops) == 1 and hops[0][1] in l3_svi:
                    gw, oif = hops[0]
                    vni = l3_svi[oif]
                    rmac = self.neigh.get((oif, gw), (None, 0))[0]
                    rmac = rmac.lower() if rmac else None
                    dsts = fdb_self.get((vxlan_of_vni[vni], rmac)) if rmac else None
                    vtep = ",".join(sorted(dsts)) if dsts else None
                    value = ("vxlan", vtep, rmac, vni)
                else:
                    value = ("other", ";".join(sorted(f"{g}%{names.get(o, o)}" for g, o in hops)))
            elif table == 254 and plen == 32 and dst in vteps:
                key = ("underlay", dst)
                if rtype in (RTN_BLACKHOLE, RTN_UNREACHABLE, RTN_PROHIBIT):
                    value = ("drop",)
                else:
                    value = ("ecmp", tuple(sorted(g or names.get(o, str(o)) for g, o in hops)))
            else:
                continue
            if key not in best or prio < best[key][0]:
                best[key] = (prio, value)
        obs.update({k: v for k, (_p, v) in best.items()})
        return obs


class KernelObserver:
    def __init__(self, pid: int, rcvbuf: int = 4 << 20, incremental: bool = False) -> None:
        with netns(pid):
            self.ipr = IPRoute()
            self.events = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_ROUTE)
            self.events.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
            self.events.bind((0, 0))
            for group in EVENT_GROUPS:
                self.events.setsockopt(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, group)
            self.events.setblocking(False)
        self.incremental = incremental
        self.marshal = MarshalRtnl()
        self.tables: Optional[KernelTables] = None
        self.need_resync = True
        self.need_fdb = False
        self.overflows = 0
        self.resyncs = 0

    def fileno(self) -> int:
        return self.events.fileno()

    def drain(self) -> int:
        """Consume pending notifications. Returns the number that may change the observed
        state (every notification in full mode)."""
        n = 0
        while True:
            try:
                data = self.events.recv(1 << 17)
            except BlockingIOError:
                return n
            except OSError:  # ENOBUFS: events lost; a full dump recovers
                self.overflows += 1
                self.need_resync = True
                n += 1
                continue
            if not self.incremental:
                n += 1
                continue
            if self.tables is None:
                continue
            for msg in self.marshal.parse(data):
                what = self.tables.apply(msg)
                if not what:
                    continue
                n += 1
                if what == "resync":
                    self.need_resync = True
                elif what == "fdb":
                    self.need_fdb = True

    def resync(self) -> None:
        """Replace the cache with a full dump. Notifications queued during the dump are
        applied afterwards; replaying a suffix of changes in order converges to the latest state."""
        self._discard()
        self.tables = KernelTables.dump(self.ipr)
        self.need_resync = self.need_fdb = False
        self.resyncs += 1

    def _discard(self) -> None:
        while True:
            try:
                self.events.recv(1 << 17)
            except BlockingIOError:
                return
            except OSError:
                self.overflows += 1

    def close(self) -> None:
        self.events.close()
        self.ipr.close()

    def read(self, cfg: LocalConfig, vteps: Set[str], expected_keys: Iterable[tuple]) -> Dict[tuple, tuple]:
        if not self.incremental:
            return KernelTables.dump(self.ipr).compose(cfg, vteps, expected_keys)
        if self.tables is None or self.need_resync:
            self.resync()
        elif self.need_fdb:
            self.tables.dump_fdb(self.ipr)
            self.need_fdb = False
        return self.tables.compose(cfg, vteps, expected_keys)
