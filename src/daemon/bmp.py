"""BMP (RFC 7854 / RFC 9069) and BGP UPDATE parsing for the DataPlaneGhost daemon.

Only the parts the daemon needs: Route Monitoring and Peer Down messages,
IPv4 unicast and L2VPN EVPN (route types 2, 3, 5).
"""
from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field
from typing import Iterator, List, Optional, Tuple

MSG_ROUTE_MONITORING = 0
MSG_PEER_DOWN = 2

PEER_GLOBAL = 0
PEER_LOC_RIB = 3
FLAG_V = 0x80  # IPv6 peer (not for Loc-RIB)
FLAG_L = 0x40  # post-policy (Adj-RIB-In)
FLAG_A = 0x20  # legacy 2-byte AS_PATH

AFI_IPV4 = 1
AFI_L2VPN = 25
SAFI_UNICAST = 1
SAFI_EVPN = 70


@dataclass(frozen=True)
class EvpnKey:
    """EVPN NLRI identity. For type 3 `ip` is the originator; for type 5 the prefix."""

    rd: str
    rtype: int
    etag: int
    mac: Optional[str] = None
    ip: Optional[str] = None
    plen: int = 0


@dataclass(frozen=True)
class Attrs:
    next_hop: Optional[str] = None
    vnis: Tuple[int, ...] = ()
    rmac: Optional[str] = None
    rts: Tuple[str, ...] = ()
    as_path: Tuple[int, ...] = ()
    origin: int = 0
    med: int = 0


@dataclass(frozen=True)
class RouteDelta:
    peer_type: int
    post_policy: bool
    peer_addr: str
    afi: int
    safi: int
    withdraw: bool
    prefix: Optional[str] = None  # IPv4 unicast
    evpn: Optional[EvpnKey] = None
    attrs: Optional[Attrs] = None


@dataclass(frozen=True)
class PeerDown:
    peer_type: int
    peer_addr: str


@dataclass
class BMPStream:
    """Incremental framing: feed bytes, get parsed events."""

    buf: bytearray = field(default_factory=bytearray)
    errors: int = 0

    def feed(self, data: bytes) -> List[object]:
        self.buf += data
        out: List[object] = []
        while len(self.buf) >= 6:
            version, length, mtype = struct.unpack_from("!BIB", self.buf, 0)
            if version != 3 or length < 6:
                raise ValueError(f"bad BMP header version={version} length={length}")
            if len(self.buf) < length:
                break
            body = bytes(self.buf[6:length])
            del self.buf[:length]
            try:
                out.extend(parse_message(mtype, body))
            except (struct.error, IndexError, ValueError):
                self.errors += 1
        return out


def parse_message(mtype: int, body: bytes) -> Iterator[object]:
    if mtype not in (MSG_ROUTE_MONITORING, MSG_PEER_DOWN):
        return
    peer_type, flags = body[0], body[1]
    if peer_type != PEER_LOC_RIB and flags & FLAG_V:
        peer_addr = socket.inet_ntop(socket.AF_INET6, body[10:26])
    else:
        peer_addr = socket.inet_ntop(socket.AF_INET, body[22:26])
    if mtype == MSG_PEER_DOWN:
        yield PeerDown(peer_type, peer_addr)
        return
    post = peer_type != PEER_LOC_RIB and bool(flags & FLAG_L)
    as_len = 2 if (peer_type != PEER_LOC_RIB and flags & FLAG_A) else 4
    yield from parse_update(body[42:], peer_type, post, peer_addr, as_len)


def _ipv4_prefixes(data: bytes) -> Iterator[str]:
    i = 0
    while i < len(data):
        plen = data[i]
        nbytes = (plen + 7) // 8
        raw = data[i + 1:i + 1 + nbytes] + b"\x00" * (4 - nbytes)
        yield f"{socket.inet_ntoa(raw)}/{plen}"
        i += 1 + nbytes


def _fmt_rd(raw: bytes) -> str:
    kind = struct.unpack_from("!H", raw, 0)[0]
    if kind == 0:
        asn, num = struct.unpack_from("!HI", raw, 2)
        return f"{asn}:{num}"
    if kind == 1:
        return f"{socket.inet_ntoa(raw[2:6])}:{struct.unpack_from('!H', raw, 6)[0]}"
    asn, num = struct.unpack_from("!IH", raw, 2)
    return f"{asn}:{num}"


def _mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def _ip(raw: bytes) -> str:
    fam = socket.AF_INET if len(raw) == 4 else socket.AF_INET6
    return socket.inet_ntop(fam, raw)


def parse_evpn_nlri(data: bytes) -> Iterator[Tuple[EvpnKey, Tuple[int, ...]]]:
    i = 0
    while i + 2 <= len(data):
        rtype, rlen = data[i], data[i + 1]
        v = data[i + 2:i + 2 + rlen]
        if len(v) != rlen:
            raise ValueError("truncated EVPN NLRI")
        i += 2 + rlen
        if rtype == 2:
            rd = _fmt_rd(v[:8])
            etag = struct.unpack_from("!I", v, 18)[0]
            mac = _mac(v[23:29])
            iplen = v[29] // 8
            ip = _ip(v[30:30 + iplen]) if iplen else None
            rest = v[30 + iplen:]
            vnis = tuple(int.from_bytes(rest[j:j + 3], "big") for j in range(0, len(rest), 3))
            yield EvpnKey(rd, 2, etag, mac=mac, ip=ip), vnis
        elif rtype == 3:
            rd = _fmt_rd(v[:8])
            etag = struct.unpack_from("!I", v, 8)[0]
            iplen = v[12] // 8
            yield EvpnKey(rd, 3, etag, ip=_ip(v[13:13 + iplen])), ()
        elif rtype == 5:
            rd = _fmt_rd(v[:8])
            etag = struct.unpack_from("!I", v, 18)[0]
            plen = v[22]
            width = 4 if rlen == 34 else 16
            ip = _ip(v[23:23 + width])
            vni = int.from_bytes(v[23 + 2 * width:26 + 2 * width], "big")
            yield EvpnKey(rd, 5, etag, ip=ip, plen=plen), (vni,)


def _parse_ext_communities(val: bytes) -> Tuple[Optional[str], Tuple[str, ...]]:
    rmac, rts = None, []
    for i in range(0, len(val), 8):
        c = val[i:i + 8]
        if c[0] == 0x06 and c[1] == 0x03:
            rmac = _mac(c[2:8])
        elif c[1] == 0x02 and c[0] == 0x00:
            asn, num = struct.unpack_from("!HI", c, 2)
            rts.append(f"{asn}:{num}")
        elif c[1] == 0x02 and c[0] == 0x02:
            asn, num = struct.unpack_from("!IH", c, 2)
            rts.append(f"{asn}:{num}")
    return rmac, tuple(rts)


def parse_update(pdu: bytes, peer_type: int, post: bool, peer_addr: str, as_len: int = 4) -> Iterator[RouteDelta]:
    if len(pdu) < 23 or pdu[18] != 2:
        return
    body = pdu[19:struct.unpack_from("!H", pdu, 16)[0]]
    wlen = struct.unpack_from("!H", body, 0)[0]
    withdrawn = body[2:2 + wlen]
    pos = 2 + wlen
    alen = struct.unpack_from("!H", body, pos)[0]
    pos += 2
    end = pos + alen
    next_hop, as_path, origin, med, rmac, rts, pmsi_vni = None, [], 0, 0, None, (), None
    reach: Optional[Tuple[int, int, bytes]] = None
    unreach: Optional[Tuple[int, int, bytes]] = None
    while pos < end:
        flags, atype = body[pos], body[pos + 1]
        if flags & 0x10:
            length = struct.unpack_from("!H", body, pos + 2)[0]
            pos += 4
        else:
            length = body[pos + 2]
            pos += 3
        val = body[pos:pos + length]
        pos += length
        if atype == 1:
            origin = val[0]
        elif atype == 2:
            j = 0
            while j < len(val):
                count = val[j + 1]
                j += 2
                for _ in range(count):
                    as_path.append(int.from_bytes(val[j:j + as_len], "big"))
                    j += as_len
        elif atype == 3:
            next_hop = socket.inet_ntoa(val[:4])
        elif atype == 4:
            med = struct.unpack("!I", val)[0]
        elif atype == 14:
            afi, safi, nhlen = struct.unpack_from("!HBB", val, 0)
            nh = val[4:4 + nhlen]
            if nhlen in (4, 16):
                next_hop = _ip(nh)
            elif nhlen == 32:
                next_hop = _ip(nh[:16])
            reach = (afi, safi, val[5 + nhlen:])
        elif atype == 15:
            afi, safi = struct.unpack_from("!HB", val, 0)
            unreach = (afi, safi, val[3:])
        elif atype == 16:
            rmac, rts = _parse_ext_communities(val)
        elif atype == 22 and len(val) >= 5:
            pmsi_vni = int.from_bytes(val[2:5], "big")
    nlri = body[end:]
    attrs = Attrs(next_hop, (), rmac, rts, tuple(as_path), origin, med)

    def mk(afi, safi, withdraw, **kw):
        return RouteDelta(peer_type, post, peer_addr, afi, safi, withdraw, **kw)

    for p in _ipv4_prefixes(withdrawn):
        yield mk(AFI_IPV4, SAFI_UNICAST, True, prefix=p)
    for part, is_withdraw in ((unreach, True), (reach, False)):
        if part is None:
            continue
        afi, safi, data = part
        if afi == AFI_L2VPN and safi == SAFI_EVPN:
            for key, vnis in parse_evpn_nlri(data):
                if key.rtype == 3 and pmsi_vni is not None:
                    vnis = (pmsi_vni,)
                a = None if is_withdraw else Attrs(next_hop, vnis, rmac, rts, tuple(as_path), origin, med)
                yield mk(afi, safi, is_withdraw, evpn=key, attrs=a)
        elif afi == AFI_IPV4 and safi == SAFI_UNICAST:
            for p in _ipv4_prefixes(data):
                yield mk(afi, safi, is_withdraw, prefix=p, attrs=None if is_withdraw else attrs)
    for p in _ipv4_prefixes(nlri):
        yield mk(AFI_IPV4, SAFI_UNICAST, False, prefix=p, attrs=attrs)
