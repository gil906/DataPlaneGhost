"""Zero-Hot-Path Linux RTNETLINK Multicast Data-Plane Collector.

Subscribes strictly to:
  - RTNLGRP_LINK (1)
  - RTNLGRP_NEIGH (3)
  - RTNLGRP_IPV4_ROUTE (5)
  - RTNLGRP_IPV6_ROUTE (9)

Features:
  - Non-blocking AF_NETLINK / NETLINK_ROUTE raw socket
  - Optional container network namespace entry via libc setns(CLONE_NEWNET)
  - Configurable SO_RCVBUF (supports Fault F1 small-buffer overflow experiments)
  - Explicit ENOBUFS handling: increments enobufs_count, stamps CLOCK_MONOTONIC,
    and immediately triggers scoped NLM_F_DUMP full-table resynchronization
  - Full binary parser for RTM_NEWROUTE/RTM_DELROUTE (including RTA_MULTIPATH
    ECMP nexthops, VRF table IDs, VXLAN encap), RTM_NEWNEIGH/RTM_DELNEIGH
    (AF_INET/AF_INET6 SVI neighbors -> PENDING_NEIGH, and AF_BRIDGE VXLAN FDB
    with NDA_DST remote VTEP & NDA_LLADDR MAC), and RTM_NEWLINK/RTM_DELLINK.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import errno
import os
import select
import socket
import struct
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from .models import CanonicalTuple, MonotonicEvent, monotonic_ns, normalize_ip, normalize_mac


# Linux Netlink constants
NETLINK_ROUTE = 0
SOL_NETLINK = 270
NETLINK_ADD_MEMBERSHIP = 1
NETLINK_EXT_ACK = 11
SO_RCVBUFFORCE = 33
CLONE_NEWNET = 0x40000000

# Netlink message flags & types
NLM_F_REQUEST = 0x0001
NLM_F_MULTI = 0x0002
NLM_F_ROOT = 0x0100
NLM_F_MATCH = 0x0200
NLM_F_DUMP = NLM_F_ROOT | NLM_F_MATCH

NLMSG_NOOP = 1
NLMSG_ERROR = 2
NLMSG_DONE = 3

RTM_NEWLINK = 16
RTM_DELLINK = 17
RTM_GETLINK = 18
RTM_NEWROUTE = 24
RTM_DELROUTE = 25
RTM_GETROUTE = 26
RTM_NEWNEIGH = 28
RTM_DELNEIGH = 29
RTM_GETNEIGH = 30
RTM_NEWNEXTHOP = 104
RTM_DELNEXTHOP = 105
RTM_GETNEXTHOP = 106

# RTNETLINK multicast groups (verified against <linux/rtnetlink.h>)
RTNLGRP_LINK = 1
RTNLGRP_NEIGH = 3
RTNLGRP_IPV4_ROUTE = 7
RTNLGRP_IPV6_ROUTE = 11
RTNLGRP_NEXTHOP = 32

# Linux Nexthop Object attributes (NHA_*)
NHA_ID = 1
NHA_GROUP = 2
NHA_OIF = 4
NHA_GATEWAY = 5
NHMSG_HDR_FMT = "=BBBBI"
NHMSG_HDR_LEN = struct.calcsize(NHMSG_HDR_FMT)
NH_GRP_ENTRY_FMT = "=IB3x"
NH_GRP_ENTRY_LEN = struct.calcsize(NH_GRP_ENTRY_FMT)

# Route attributes (RTA_*)
RTA_DST = 1
RTA_OIF = 4
RTA_GATEWAY = 5
RTA_MULTIPATH = 9
RTA_TABLE = 15
RTA_ENCAP_TYPE = 21
RTA_ENCAP = 22
RTA_NH_ID = 30

# Neighbor attributes (NDA_*) & states (NUD_*)
AF_BRIDGE = 7
NDA_DST = 1
NDA_LLADDR = 2
NDA_VLAN = 5
NDA_MASTER = 9
NDA_VNI = 14

NUD_INCOMPLETE = 0x01
NUD_REACHABLE = 0x02
NUD_STALE = 0x04
NUD_DELAY = 0x08
NUD_PROBE = 0x10
NUD_FAILED = 0x20
NUD_NOARP = 0x40
NUD_PERMANENT = 0x80

PENDING_NUD_MASK = NUD_INCOMPLETE | NUD_PROBE | NUD_DELAY

# Link attributes (IFLA_*)
IFLA_IFNAME = 3
IFLA_MASTER = 10
IFLA_LINKINFO = 18
IFLA_INFO_KIND = 1
IFLA_INFO_DATA = 2
IFLA_VRF_TABLE = 1
IFLA_VXLAN_ID = 1

NLMSG_HDR_FMT = "=IHHII"
NLMSG_HDR_LEN = struct.calcsize(NLMSG_HDR_FMT)
RTMSG_FMT = "=BBBBBBBBIB"  # wait: rtmsg is 12 bytes: 8x u8 + u32 = 12B
RTMSG_HDR_FMT = "=BBBBBBBBI"
RTMSG_HDR_LEN = struct.calcsize(RTMSG_HDR_FMT)
NDMSG_HDR_FMT = "=B3xiHBB"
NDMSG_HDR_LEN = struct.calcsize(NDMSG_HDR_FMT)
IFINFOMSG_HDR_FMT = "=BBHiII"
IFINFOMSG_HDR_LEN = struct.calcsize(IFINFOMSG_HDR_FMT)
RTNEXTHOP_FMT = "=HBBi"
RTNEXTHOP_LEN = struct.calcsize(RTNEXTHOP_FMT)


def _nlmsg_align(length: int) -> int:
    return (length + 3) & ~3


def parse_rtattrs(buf: bytes) -> Dict[int, bytes]:
    """Parse Linux rtattr TLV sequence (nla_len, nla_type, payload)."""
    attrs: Dict[int, bytes] = {}
    pos = 0
    n = len(buf)
    while pos + 4 <= n:
        rta_len, rta_type = struct.unpack_from("=HH", buf, pos)
        if rta_len < 4 or pos + rta_len > n:
            break
        attrs[rta_type & 0x3FFF] = buf[pos + 4 : pos + rta_len]
        pos += _nlmsg_align(rta_len)
    return attrs


def _decode_ip(family: int, raw: bytes) -> Optional[str]:
    if family == socket.AF_INET and len(raw) >= 4:
        return socket.inet_ntop(socket.AF_INET, raw[:4])
    if family == socket.AF_INET6 and len(raw) >= 16:
        return socket.inet_ntop(socket.AF_INET6, raw[:16])
    return None


def _parse_multipath(family: int, raw: bytes) -> List[Tuple[str, int]]:
    """Parse RTA_MULTIPATH array of struct rtnexthop + nested RTA_GATEWAY."""
    nexthops: List[Tuple[str, int]] = []
    pos = 0
    n = len(raw)
    while pos + RTNEXTHOP_LEN <= n:
        rtnh_len, _flags, _hops, ifindex = struct.unpack_from(RTNEXTHOP_FMT, raw, pos)
        if rtnh_len < RTNEXTHOP_LEN or pos + rtnh_len > n:
            break
        sub_attrs = parse_rtattrs(raw[pos + RTNEXTHOP_LEN : pos + rtnh_len])
        gw = ""
        if RTA_GATEWAY in sub_attrs:
            gw = _decode_ip(family, sub_attrs[RTA_GATEWAY]) or ""
        nexthops.append((gw, ifindex))
        pos += _nlmsg_align(rtnh_len)
    return nexthops


@dataclass(frozen=True)
class RTNLRouteEvent:
    timestamp_ns: int
    action: str  # "new" | "del"
    family: int
    prefix: str
    table_id: int
    nexthops: Tuple[Tuple[str, int], ...]  # ((gw_ip, oif_index), ...)
    encap_type: int = 0
    nh_id: int = 0


@dataclass(frozen=True)
class RTNLNeighEvent:
    timestamp_ns: int
    action: str  # "new" | "del"
    family: int
    ifindex: int
    nud_state: int
    dst_ip: Optional[str] = None
    lladdr: Optional[str] = None
    vni: int = 0
    vlan: int = 0
    master_ifindex: int = 0

    @property
    def is_fdb(self) -> bool:
        return self.family == AF_BRIDGE

    @property
    def pending_neigh(self) -> bool:
        return bool(self.nud_state & PENDING_NUD_MASK)


@dataclass(frozen=True)
class RTNLLinkEvent:
    timestamp_ns: int
    action: str  # "new" | "del"
    ifindex: int
    ifname: str
    master_ifindex: int = 0
    kind: str = ""
    vrf_table_id: Optional[int] = None
    vxlan_vni: Optional[int] = None


@dataclass(frozen=True)
class RTNLNexthopEvent:
    timestamp_ns: int
    action: str  # "new" | "del"
    nh_id: int
    family: int
    oif: int = 0
    gateway: Optional[str] = None
    group_ids: Tuple[int, ...] = ()


def parse_nlmsg_stream(
    raw: bytes, ts_ns: Optional[int] = None
) -> Tuple[List[object], bool]:
    """Decode one or more Netlink messages from a raw recv buffer.

    Returns (events, saw_done) where events are RTNLRouteEvent, RTNLNeighEvent,
    or RTNLLinkEvent instances.
    """
    stamp = ts_ns if ts_ns is not None else monotonic_ns()
    events: List[object] = []
    saw_done = False
    pos = 0
    n = len(raw)

    while pos + NLMSG_HDR_LEN <= n:
        nlmsg_len, nlmsg_type, _flags, _seq, _pid = struct.unpack_from(NLMSG_HDR_FMT, raw, pos)
        if nlmsg_len < NLMSG_HDR_LEN or pos + nlmsg_len > n:
            break
        payload = raw[pos + NLMSG_HDR_LEN : pos + nlmsg_len]
        pos += _nlmsg_align(nlmsg_len)

        if nlmsg_type == NLMSG_DONE:
            saw_done = True
            continue
        if nlmsg_type in (NLMSG_NOOP, NLMSG_ERROR):
            continue

        if nlmsg_type in (RTM_NEWROUTE, RTM_DELROUTE) and len(payload) >= RTMSG_HDR_LEN:
            family, dst_len, _src_len, _tos, rtm_table, _proto, _scope, _rtype, _rflags = (
                struct.unpack_from(RTMSG_HDR_FMT, payload, 0)
            )
            if family not in (socket.AF_INET, socket.AF_INET6):
                continue
            attrs = parse_rtattrs(payload[RTMSG_HDR_LEN:])
            table_id = rtm_table
            if RTA_TABLE in attrs and len(attrs[RTA_TABLE]) >= 4:
                table_id = struct.unpack("=I", attrs[RTA_TABLE][:4])[0]
            if RTA_DST in attrs:
                dst_ip = _decode_ip(family, attrs[RTA_DST]) or ("0.0.0.0" if family == socket.AF_INET else "::")
            else:
                dst_ip = "0.0.0.0" if family == socket.AF_INET else "::"
            prefix = f"{dst_ip}/{dst_len}"

            nhs: List[Tuple[str, int]] = []
            if RTA_MULTIPATH in attrs:
                nhs.extend(_parse_multipath(family, attrs[RTA_MULTIPATH]))
            else:
                gw = _decode_ip(family, attrs[RTA_GATEWAY]) if RTA_GATEWAY in attrs else ""
                oif = struct.unpack("=I", attrs[RTA_OIF][:4])[0] if RTA_OIF in attrs and len(attrs[RTA_OIF]) >= 4 else 0
                if gw or oif:
                    nhs.append((gw or "", oif))

            encap_type = (
                struct.unpack("=H", attrs[RTA_ENCAP_TYPE][:2])[0]
                if RTA_ENCAP_TYPE in attrs and len(attrs[RTA_ENCAP_TYPE]) >= 2
                else 0
            )
            nh_id = (
                struct.unpack("=I", attrs[RTA_NH_ID][:4])[0]
                if RTA_NH_ID in attrs and len(attrs[RTA_NH_ID]) >= 4
                else 0
            )
            events.append(
                RTNLRouteEvent(
                    timestamp_ns=stamp,
                    action="new" if nlmsg_type == RTM_NEWROUTE else "del",
                    family=family,
                    prefix=prefix,
                    table_id=table_id,
                    nexthops=tuple(nhs),
                    encap_type=encap_type,
                    nh_id=nh_id,
                )
            )

        elif nlmsg_type in (RTM_NEWNEIGH, RTM_DELNEIGH) and len(payload) >= NDMSG_HDR_LEN:
            family, ifindex, nud_state, _ndm_flags, _ndm_type = struct.unpack_from(
                NDMSG_HDR_FMT, payload, 0
            )
            attrs = parse_rtattrs(payload[NDMSG_HDR_LEN:])
            dst_ip: Optional[str] = None
            if NDA_DST in attrs:
                dst_raw = attrs[NDA_DST]
                if len(dst_raw) == 4:
                    dst_ip = socket.inet_ntop(socket.AF_INET, dst_raw)
                elif len(dst_raw) == 16:
                    dst_ip = socket.inet_ntop(socket.AF_INET6, dst_raw)
            lladdr: Optional[str] = None
            if NDA_LLADDR in attrs and len(attrs[NDA_LLADDR]) >= 6:
                lladdr = normalize_mac(":".join(f"{b:02x}" for b in attrs[NDA_LLADDR][:6]))
            vni = (
                struct.unpack("=I", attrs[NDA_VNI][:4])[0]
                if NDA_VNI in attrs and len(attrs[NDA_VNI]) >= 4
                else 0
            )
            vlan = (
                struct.unpack("=H", attrs[NDA_VLAN][:2])[0]
                if NDA_VLAN in attrs and len(attrs[NDA_VLAN]) >= 2
                else 0
            )
            master = (
                struct.unpack("=I", attrs[NDA_MASTER][:4])[0]
                if NDA_MASTER in attrs and len(attrs[NDA_MASTER]) >= 4
                else 0
            )
            events.append(
                RTNLNeighEvent(
                    timestamp_ns=stamp,
                    action="new" if nlmsg_type == RTM_NEWNEIGH else "del",
                    family=family,
                    ifindex=ifindex,
                    nud_state=nud_state,
                    dst_ip=normalize_ip(dst_ip),
                    lladdr=lladdr,
                    vni=vni,
                    vlan=vlan,
                    master_ifindex=master,
                )
            )

        elif nlmsg_type in (RTM_NEWLINK, RTM_DELLINK) and len(payload) >= IFINFOMSG_HDR_LEN:
            _family, _pad, _ifi_type, ifindex, _ifi_flags, _ifi_change = struct.unpack_from(
                IFINFOMSG_HDR_FMT, payload, 0
            )
            attrs = parse_rtattrs(payload[IFINFOMSG_HDR_LEN:])
            ifname = attrs.get(IFLA_IFNAME, b"").rstrip(b"\x00").decode("utf-8", errors="replace")
            master = (
                struct.unpack("=I", attrs[IFLA_MASTER][:4])[0]
                if IFLA_MASTER in attrs and len(attrs[IFLA_MASTER]) >= 4
                else 0
            )
            kind = ""
            vrf_table_id: Optional[int] = None
            vxlan_vni: Optional[int] = None
            if IFLA_LINKINFO in attrs:
                li = parse_rtattrs(attrs[IFLA_LINKINFO])
                kind = li.get(IFLA_INFO_KIND, b"").rstrip(b"\x00").decode("utf-8", errors="replace")
                if IFLA_INFO_DATA in li:
                    idata = parse_rtattrs(li[IFLA_INFO_DATA])
                    if kind == "vrf" and IFLA_VRF_TABLE in idata and len(idata[IFLA_VRF_TABLE]) >= 4:
                        vrf_table_id = struct.unpack("=I", idata[IFLA_VRF_TABLE][:4])[0]
                    elif kind == "vxlan" and IFLA_VXLAN_ID in idata and len(idata[IFLA_VXLAN_ID]) >= 4:
                        vxlan_vni = struct.unpack("=I", idata[IFLA_VXLAN_ID][:4])[0]
            events.append(
                RTNLLinkEvent(
                    timestamp_ns=stamp,
                    action="new" if nlmsg_type == RTM_NEWLINK else "del",
                    ifindex=ifindex,
                    ifname=ifname,
                    master_ifindex=master,
                    kind=kind,
                    vrf_table_id=vrf_table_id,
                    vxlan_vni=vxlan_vni,
                )
            )

        elif nlmsg_type in (RTM_NEWNEXTHOP, RTM_DELNEXTHOP) and len(payload) >= NHMSG_HDR_LEN:
            family, _scope, _proto, _res, _flags = struct.unpack_from(NHMSG_HDR_FMT, payload, 0)
            attrs = parse_rtattrs(payload[NHMSG_HDR_LEN:])
            nh_id = struct.unpack("=I", attrs[NHA_ID][:4])[0] if NHA_ID in attrs and len(attrs[NHA_ID]) >= 4 else 0
            oif = struct.unpack("=I", attrs[NHA_OIF][:4])[0] if NHA_OIF in attrs and len(attrs[NHA_OIF]) >= 4 else 0
            gw = _decode_ip(family, attrs[NHA_GATEWAY]) if NHA_GATEWAY in attrs else None
            group_ids: List[int] = []
            if NHA_GROUP in attrs:
                graw = attrs[NHA_GROUP]
                for off in range(0, len(graw) - (len(graw) % NH_GRP_ENTRY_LEN), NH_GRP_ENTRY_LEN):
                    gid, _w = struct.unpack_from(NH_GRP_ENTRY_FMT, graw, off)
                    group_ids.append(gid)
            events.append(
                RTNLNexthopEvent(
                    timestamp_ns=stamp,
                    action="new" if nlmsg_type == RTM_NEWNEXTHOP else "del",
                    nh_id=nh_id,
                    family=family,
                    oif=oif,
                    gateway=normalize_ip(gw),
                    group_ids=tuple(group_ids),
                )
            )

    return events, saw_done


def _open_netlink_in_netns(netns_path: Optional[str]) -> socket.socket:
    """Create a NETLINK_ROUTE socket, optionally inside another Linux network namespace."""
    if not netns_path:
        return socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_ROUTE)

    libc_name = ctypes.util.find_library("c") or "libc.so.6"
    libc = ctypes.CDLL(libc_name, use_errno=True)
    orig_fd = os.open("/proc/self/ns/net", os.O_RDONLY)
    target_fd = os.open(netns_path, os.O_RDONLY)
    try:
        if libc.setns(target_fd, CLONE_NEWNET) != 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err), netns_path)
        return socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_ROUTE)
    finally:
        libc.setns(orig_fd, CLONE_NEWNET)
        os.close(target_fd)
        os.close(orig_fd)


class RTNLCollector:
    """Non-blocking Linux RTNETLINK multicast collector with ENOBUFS NLM_F_DUMP recovery."""

    SUBSCRIBED_GROUPS = (
        RTNLGRP_LINK,
        RTNLGRP_NEIGH,
        RTNLGRP_IPV4_ROUTE,
        RTNLGRP_IPV6_ROUTE,
        RTNLGRP_NEXTHOP,
    )

    def __init__(
        self,
        rcvbuf_bytes: int = 4 * 1024 * 1024,
        netns_path: Optional[str] = None,
        switch_id: str = "local",
        on_event: Optional[Callable[[MonotonicEvent], None]] = None,
    ) -> None:
        self.rcvbuf_bytes = int(rcvbuf_bytes)
        self.netns_path = netns_path
        self.switch_id = switch_id
        self.on_event = on_event

        self._sock: Optional[socket.socket] = None
        self._seq: int = 1

        # Operational metrics
        self.enobufs_count: int = 0
        self.resync_count: int = 0
        self.last_enobufs_ns: int = 0
        self.events_processed: int = 0

        # Live kernel state tables
        self.ifindex_to_name: Dict[int, str] = {}
        self.table_to_vrf: Dict[int, str] = {254: "default"}
        self.ifindex_to_vni: Dict[int, int] = {}
        self.nexthops_by_id: Dict[int, RTNLNexthopEvent] = {}
        self.routes: Dict[Tuple[str, str], RTNLRouteEvent] = {}  # (vrf, prefix) -> event
        self.neighs: Dict[Tuple[int, str], RTNLNeighEvent] = {}  # (ifindex, dst_ip) -> event
        self.fdb: Dict[Tuple[int, str], RTNLNeighEvent] = {}     # (vni_or_ifindex, mac) -> event
        self.audit_log: List[MonotonicEvent] = []

    def open(self) -> None:
        sock = _open_netlink_in_netns(self.netns_path)
        try:
            sock.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, self.rcvbuf_bytes)
        except OSError:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, self.rcvbuf_bytes)
        sock.bind((0, 0))
        for grp in self.SUBSCRIBED_GROUPS:
            sock.setsockopt(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, grp)
        sock.setblocking(False)
        self._sock = sock

    def close(self) -> None:
        if self._sock is not None:
            self._sock.close()
            self._sock = None

    def fileno(self) -> int:
        if self._sock is None:
            raise RuntimeError("RTNLCollector socket is not open")
        return self._sock.fileno()

    def _next_seq(self) -> int:
        seq = self._seq
        self._seq += 1
        return seq

    def _send_dump_request(self, rtm_type: int, family: int) -> None:
        if self._sock is None:
            return
        seq = self._next_seq()
        if rtm_type == RTM_GETLINK:
            body = struct.pack(IFINFOMSG_HDR_FMT, family, 0, 0, 0, 0, 0)
        elif rtm_type == RTM_GETROUTE:
            body = struct.pack(RTMSG_HDR_FMT, family, 0, 0, 0, 0, 0, 0, 0, 0)
        elif rtm_type == RTM_GETNEXTHOP:
            body = struct.pack(NHMSG_HDR_FMT, family, 0, 0, 0, 0)
        else:
            body = struct.pack(NDMSG_HDR_FMT, family, 0, 0, 0, 0)
        total_len = NLMSG_HDR_LEN + len(body)
        hdr = struct.pack(NLMSG_HDR_FMT, total_len, rtm_type, NLM_F_REQUEST | NLM_F_DUMP, seq, 0)
        self._sock.send(hdr + body)

    def _drain_dump(self, timeout_sec: float = 1.0) -> None:
        if self._sock is None:
            return
        deadline = monotonic_ns() + int(timeout_sec * 1e9)
        while monotonic_ns() < deadline:
            remaining = max(0.01, (deadline - monotonic_ns()) / 1e9)
            rlist, _, _ = select.select([self._sock], [], [], min(0.1, remaining))
            if not rlist:
                break
            try:
                raw = self._sock.recv(131072)
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    break
                if exc.errno == errno.ENOBUFS:
                    self.enobufs_count += 1
                    self.last_enobufs_ns = monotonic_ns()
                    continue
                raise
            evts, done = parse_nlmsg_stream(raw, ts_ns=monotonic_ns())
            for evt in evts:
                self.apply_event(evt)
            if done:
                break

    def dump_resync(self) -> int:
        """Execute a scoped NLM_F_DUMP resynchronization across links, routes, neighs, and FDB."""
        self.resync_count += 1
        ts_ns = monotonic_ns()
        self.routes.clear()
        self.neighs.clear()
        self.fdb.clear()
        self.nexthops_by_id.clear()

        if self._sock is not None:
            for rtm_type, family in (
                (RTM_GETLINK, socket.AF_UNSPEC),
                (RTM_GETNEXTHOP, socket.AF_UNSPEC),
                (RTM_GETROUTE, socket.AF_INET),
                (RTM_GETROUTE, socket.AF_INET6),
                (RTM_GETNEIGH, socket.AF_INET),
                (RTM_GETNEIGH, socket.AF_INET6),
                (RTM_GETNEIGH, AF_BRIDGE),
            ):
                self._send_dump_request(rtm_type, family)
                self._drain_dump()

        rec = MonotonicEvent(
            timestamp_ns=ts_ns,
            switch_id=self.switch_id,
            source="rtnl",
            event_type="RTNL_DUMP_RESYNC",
            key="*",
            payload={
                "resync_count": self.resync_count,
                "enobufs_count": self.enobufs_count,
                "routes": len(self.routes),
                "neighs": len(self.neighs),
                "fdb": len(self.fdb),
            },
        )
        self.audit_log.append(rec)
        if self.on_event:
            self.on_event(rec)
        return len(self.routes) + len(self.neighs) + len(self.fdb)

    def handle_enobufs(self, ts_ns: Optional[int] = None) -> None:
        """Explicit ENOBUFS handler: records monotonic fault and immediately resyncs via NLM_F_DUMP."""
        stamp = ts_ns if ts_ns is not None else monotonic_ns()
        self.enobufs_count += 1
        self.last_enobufs_ns = stamp
        rec = MonotonicEvent(
            timestamp_ns=stamp,
            switch_id=self.switch_id,
            source="rtnl",
            event_type="RTNL_ENOBUFS",
            key="*",
            payload={"enobufs_count": self.enobufs_count, "rcvbuf_bytes": self.rcvbuf_bytes},
        )
        self.audit_log.append(rec)
        if self.on_event:
            self.on_event(rec)
        self.dump_resync()

    def poll_once(self, timeout_sec: float = 0.05) -> List[object]:
        """Non-blocking poll and decode of queued RTNETLINK multicast events."""
        if self._sock is None:
            return []
        rlist, _, _ = select.select([self._sock], [], [], timeout_sec)
        if not rlist:
            return []

        collected: List[object] = []
        while True:
            try:
                raw = self._sock.recv(131072)
            except OSError as exc:
                if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    break
                if exc.errno == errno.ENOBUFS:
                    self.handle_enobufs()
                    break
                raise
            evts, _ = parse_nlmsg_stream(raw, ts_ns=monotonic_ns())
            for evt in evts:
                self.apply_event(evt)
                collected.append(evt)
        return collected

    def apply_event(self, evt: object) -> None:
        self.events_processed += 1
        if isinstance(evt, RTNLLinkEvent):
            if evt.action == "new":
                self.ifindex_to_name[evt.ifindex] = evt.ifname
                if evt.vrf_table_id is not None:
                    self.table_to_vrf[evt.vrf_table_id] = evt.ifname
                if evt.vxlan_vni is not None:
                    self.ifindex_to_vni[evt.ifindex] = evt.vxlan_vni
            else:
                self.ifindex_to_name.pop(evt.ifindex, None)
                self.ifindex_to_vni.pop(evt.ifindex, None)
        elif isinstance(evt, RTNLRouteEvent):
            vrf = self.table_to_vrf.get(evt.table_id, f"table_{evt.table_id}")
            key = (vrf, evt.prefix)
            if evt.action == "new":
                self.routes[key] = evt
            else:
                self.routes.pop(key, None)
        elif isinstance(evt, RTNLNexthopEvent):
            if evt.action == "new":
                self.nexthops_by_id[evt.nh_id] = evt
            else:
                self.nexthops_by_id.pop(evt.nh_id, None)
        elif isinstance(evt, RTNLNeighEvent):
            if evt.is_fdb and evt.lladdr:
                vni = evt.vni or self.ifindex_to_vni.get(evt.ifindex, 0)
                fkey = (vni, evt.lladdr)
                if evt.action == "new":
                    self.fdb[fkey] = evt
                else:
                    self.fdb.pop(fkey, None)
            elif evt.dst_ip:
                nkey = (evt.ifindex, evt.dst_ip)
                if evt.action == "new":
                    self.neighs[nkey] = evt
                else:
                    self.neighs.pop(nkey, None)

    def _resolve_nh_id(self, nh_id: int) -> List[Tuple[str, int]]:
        nh = self.nexthops_by_id.get(nh_id)
        if nh is None:
            return []
        if nh.group_ids:
            out: List[Tuple[str, int]] = []
            for gid in nh.group_ids:
                member = self.nexthops_by_id.get(gid)
                if member and (member.gateway or member.oif):
                    out.append((member.gateway or "", member.oif))
            return out
        return [(nh.gateway or "", nh.oif)] if (nh.gateway or nh.oif) else []

    def get_canonical_route(self, vrf: str, prefix: str, vni: int = 0) -> Optional[CanonicalTuple]:
        """Project a live Linux FIB entry into an OID-invariant CanonicalTuple."""
        evt = self.routes.get((vrf, prefix.lower()))
        if evt is None:
            return None
        raw_nhs = list(evt.nexthops)
        if not raw_nhs and evt.nh_id:
            raw_nhs = self._resolve_nh_id(evt.nh_id)
        nhs: List[Tuple[str, str]] = []
        pending = False
        for gw, oif in raw_nhs:
            ifname = self.ifindex_to_name.get(oif, str(oif) if oif else "")
            nhs.append((gw, ifname))
            if gw and (oif, gw) in self.neighs and self.neighs[(oif, gw)].pending_neigh:
                pending = True
        return CanonicalTuple.create(
            vrf=vrf,
            vni=vni,
            key=prefix,
            nh_multiset=nhs,
            pending_neigh=pending,
        )

    def get_canonical_fdb(self, vrf: str, vni: int, mac: str) -> Optional[CanonicalTuple]:
        """Project a live Linux VXLAN FDB entry into an OID-invariant CanonicalTuple."""
        norm_mac = normalize_mac(mac)
        if not norm_mac:
            return None
        evt = self.fdb.get((vni, norm_mac))
        if evt is None:
            return None
        ifname = self.ifindex_to_name.get(evt.ifindex, str(evt.ifindex))
        return CanonicalTuple.create(
            vrf=vrf,
            vni=vni,
            key=norm_mac,
            nh_multiset=[(evt.dst_ip or "", ifname)] if evt.dst_ip else [],
            encap_vtep=evt.dst_ip,
            rmac=norm_mac if evt.dst_ip else None,
            pending_neigh=False,
        )
