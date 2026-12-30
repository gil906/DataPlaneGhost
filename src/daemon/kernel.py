"""Observed forwarding state of a Linux (FRR) leaf, read over RTNETLINK inside its netns.

Event sockets only signal "something changed"; every change triggers a full
re-read (tables on these leaves are small; documented scalability limit).
"""
from __future__ import annotations

import os
import socket
from contextlib import contextmanager
from typing import Dict, Iterable, Optional, Set, Tuple

from pyroute2 import IPRoute

from .control import LocalConfig

NETLINK_ROUTE = 0
SOL_NETLINK = 270
NETLINK_ADD_MEMBERSHIP = 1
# link, neighbour (incl. bridge FDB), ipv4 ifaddr, ipv4 route, nexthop objects
EVENT_GROUPS = (1, 3, 5, 7, 32)
NTF_EXT_LEARNED = 0x10
RTN_BLACKHOLE, RTN_UNREACHABLE, RTN_PROHIBIT = 6, 7, 8
RTPROT_BGP = 186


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


class KernelObserver:
    def __init__(self, pid: int, rcvbuf: int = 4 << 20) -> None:
        with netns(pid):
            self.ipr = IPRoute()
            self.events = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_ROUTE)
            self.events.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
            self.events.bind((0, 0))
            for group in EVENT_GROUPS:
                self.events.setsockopt(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, group)
            self.events.setblocking(False)
        self.overflows = 0

    def fileno(self) -> int:
        return self.events.fileno()

    def drain(self) -> int:
        n = 0
        while True:
            try:
                self.events.recv(1 << 16)
                n += 1
            except BlockingIOError:
                return n
            except OSError:  # ENOBUFS: events lost; the full re-read recovers
                self.overflows += 1
                n += 1

    def close(self) -> None:
        self.events.close()
        self.ipr.close()

    def read(self, cfg: LocalConfig, vteps: Set[str], expected_keys: Iterable[tuple]) -> Dict[tuple, tuple]:
        ipr = self.ipr
        names, vrf_table, vxlan, bridge_master = {}, {}, {}, {}
        for link in ipr.get_links():
            idx, name = link["index"], link.get("ifname")
            names[idx] = name
            master = link.get("master")
            info = link.get("linkinfo")
            kind = info.get("kind") if info else None
            data = info.get("data") if info else None
            if kind == "vrf" and data is not None:
                vrf_table[data.get("vrf_table")] = name
            elif kind == "vxlan" and data is not None:
                vxlan[idx] = (data.get("vxlan_id"), master)
            if master:
                bridge_master[idx] = master
        svi_vni = {br: vni for _vx, (vni, br) in vxlan.items() if br}
        l3_svi = {br: v for br, v in svi_vni.items() if v in cfg.l3vni_to_vrf}
        l2_svi = {br: v for br, v in svi_vni.items() if v in cfg.l2vnis}
        vxlan_of_vni = {vni: idx for idx, (vni, _br) in vxlan.items()}
        expected_keys = set(expected_keys)
        obs: Dict[tuple, tuple] = {}

        neigh: Dict[Tuple[int, str], Tuple[Optional[str], int]] = {}
        for n in ipr.get_neighbours(family=socket.AF_INET):
            dst = n.get("dst")
            if dst:
                neigh[(n.get("ifindex"), dst)] = (n.get("lladdr"), n.get("flags") or 0)

        fdb_self: Dict[Tuple[int, str], Set[str]] = {}
        fdb_master: Dict[Tuple[int, str], int] = {}
        for n in ipr.get_neighbours(family=socket.AF_BRIDGE):
            mac, dst, port = (n.get("lladdr") or "").lower(), n.get("dst"), n.get("ifindex")
            if dst and port in vxlan:
                fdb_self.setdefault((port, mac), set()).add(dst)
            elif n.get("master"):
                br = n.get("master")
                if br in l2_svi:
                    vni = l2_svi[br]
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

        for (ifidx, ip), (lladdr, flags) in neigh.items():
            if ifidx in l3_svi and flags & NTF_EXT_LEARNED and lladdr:
                obs[("rmac", l3_svi[ifidx], ip)] = ("mac", lladdr.lower())
            elif ifidx in l2_svi and lladdr:
                key = ("neigh", l2_svi[ifidx], ip)
                if flags & NTF_EXT_LEARNED or key in expected_keys:
                    obs[key] = ("mac", lladdr.lower())

        best: Dict[tuple, Tuple[int, tuple]] = {}
        for r in ipr.get_routes(family=socket.AF_INET):
            table = r.get("table")
            dst, plen = r.get("dst"), r.get("dst_len")
            rtype, prio = r.get("type"), r.get("priority") or 0
            multipath = r.get("multipath")
            if multipath:
                hops = [(h.get("gateway"), h.get("oif")) for h in multipath]
            else:
                hops = [(r.get("gateway"), r.get("oif"))]
            if table in vrf_table:
                if rtype in (2, 3) or (dst is None and prio >= 4000000000):
                    continue
                key = ("route", vrf_table[table], f"{dst or '0.0.0.0'}/{plen}")
                via_l3 = any(oif in l3_svi for _g, oif in hops)
                if not (via_l3 or r.get("proto") == RTPROT_BGP or key in expected_keys):
                    continue
                if rtype in (RTN_BLACKHOLE, RTN_UNREACHABLE, RTN_PROHIBIT):
                    value: tuple = ("drop",)
                elif len(hops) == 1 and hops[0][1] in l3_svi:
                    gw, oif = hops[0]
                    vni = l3_svi[oif]
                    rmac = neigh.get((oif, gw), (None, 0))[0]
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
