"""RFC 7854 + RFC 9069 BMP Loc-RIB EVPN & Underlay Telemetry Collector.

Implements:
  - Async TCP server receiving binary BMP v3 streams from FRR/SONiC bgpd
  - Common Header (6B) + Per-Peer Header (42B) with RFC 9069 peer_type == 3
    (BMP_PEER_TYPE_LOC_RIB_INSTANCE) detection
  - BGP UPDATE PDU parser for:
      * IPv4/IPv6 Unicast NLRI & Withdrawn routes (underlay VTEPs & ECMP NHs)
      * EVPN (AFI=25, SAFI=70) Type-2 (MAC/IP), Type-3 (IMET), Type-5 (IP Prefix)
      * Router MAC extended community (0x06:0x03) and Route Targets
  - Switch-local CLOCK_MONOTONIC nanosecond timestamping on every delta
  - FRRControlStateSync helper using vtysh JSON snapshots for bootstrap/cross-check
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import socket
import struct
import subprocess
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence, Tuple

from .models import MonotonicEvent, monotonic_ns, normalize_ip, normalize_mac


BMP_VERSION = 3
BMP_COMMON_HDR_LEN = 6
BMP_PER_PEER_HDR_LEN = 42
BGP_HEADER_LEN = 19
BGP_MARKER = b"\xff" * 16

AFI_IPV4 = 1
AFI_IPV6 = 2
AFI_L2VPN = 25
SAFI_UNICAST = 1
SAFI_EVPN = 70


class BMPMessageType(IntEnum):
    ROUTE_MONITORING = 0
    STATISTICS_REPORT = 1
    PEER_DOWN = 2
    PEER_UP = 3
    INITIATION = 4
    TERMINATION = 5


class BMPPeerType(IntEnum):
    GLOBAL_INSTANCE = 0
    RD_INSTANCE = 1
    LOCAL_INSTANCE = 2
    LOC_RIB_INSTANCE = 3  # RFC 9069


class BGPMessageType(IntEnum):
    OPEN = 1
    UPDATE = 2
    NOTIFICATION = 3
    KEEPALIVE = 4


class BGPAttrType(IntEnum):
    ORIGIN = 1
    AS_PATH = 2
    NEXT_HOP = 3
    MED = 4
    LOCAL_PREF = 5
    COMMUNITIES = 8
    MP_REACH_NLRI = 14
    MP_UNREACH_NLRI = 15
    EXTENDED_COMMUNITIES = 16


class EVPNRouteType(IntEnum):
    ETHERNET_AUTO_DISCOVERY = 1
    MAC_IP_ADVERTISEMENT = 2
    INCLUSIVE_MULTICAST_ETHERNET_TAG = 3
    ETHERNET_SEGMENT = 4
    IP_PREFIX = 5


@dataclass(frozen=True)
class BMPPerPeerHeader:
    peer_type: int
    peer_flags: int
    peer_distinguisher: str
    peer_address: str
    peer_as: int
    peer_bgp_id: str
    timestamp_sec: int
    timestamp_usec: int

    @property
    def is_loc_rib(self) -> bool:
        return self.peer_type == BMPPeerType.LOC_RIB_INSTANCE

    @property
    def is_ipv6(self) -> bool:
        return bool(self.peer_flags & 0x80) and not self.is_loc_rib

    @property
    def is_filtered(self) -> bool:
        return bool(self.peer_flags & 0x80) if self.is_loc_rib else bool(self.peer_flags & 0x40)


@dataclass(frozen=True)
class BMPRouteDelta:
    """Single parsed BGP/EVPN Loc-RIB announce or withdraw delta."""

    timestamp_ns: int
    action: str  # "announce" | "withdraw"
    family: str  # "ipv4_unicast" | "ipv6_unicast" | "evpn_type2" | "evpn_type3" | "evpn_type5"
    is_loc_rib: bool
    rd: Optional[str] = None
    esi: Optional[str] = None
    eth_tag: int = 0
    prefix: Optional[str] = None
    mac: Optional[str] = None
    ip: Optional[str] = None
    gw_ip: Optional[str] = None
    vni: int = 0
    l3_vni: int = 0
    next_hop: Optional[str] = None
    rmac: Optional[str] = None
    route_targets: Tuple[str, ...] = ()
    peer_bgp_id: str = ""
    vrf_hint: Optional[str] = None

    @property
    def canonical_key(self) -> str:
        if self.family == "evpn_type2":
            if self.mac and self.ip:
                return f"{self.mac}|{self.ip}"
            return self.mac or self.ip or ""
        if self.family == "evpn_type3":
            return f"imet:{self.vni}:{self.ip or self.next_hop or ''}"
        return self.prefix or self.ip or ""

    def to_event(self, switch_id: str = "local") -> MonotonicEvent:
        return MonotonicEvent(
            timestamp_ns=self.timestamp_ns,
            switch_id=switch_id,
            source="bmp_loc_rib" if self.is_loc_rib else "bmp_adj_rib",
            event_type=f"{self.family}_{self.action}",
            key=self.canonical_key,
            payload={
                "action": self.action,
                "family": self.family,
                "is_loc_rib": self.is_loc_rib,
                "rd": self.rd,
                "esi": self.esi,
                "eth_tag": self.eth_tag,
                "prefix": self.prefix,
                "mac": self.mac,
                "ip": self.ip,
                "gw_ip": self.gw_ip,
                "vni": self.vni,
                "l3_vni": self.l3_vni,
                "next_hop": self.next_hop,
                "rmac": self.rmac,
                "route_targets": list(self.route_targets),
                "peer_bgp_id": self.peer_bgp_id,
                "vrf_hint": self.vrf_hint,
            },
        )


def decode_rd(raw: bytes) -> str:
    """Decode an 8-byte BGP Route Distinguisher (RFC 4364)."""
    if len(raw) != 8:
        return raw.hex()
    rd_type = struct.unpack("!H", raw[:2])[0]
    if rd_type == 0:
        asn, val = struct.unpack("!HI", raw[2:8])
        return f"{asn}:{val}"
    if rd_type == 1:
        ip = socket.inet_ntop(socket.AF_INET, raw[2:6])
        val = struct.unpack("!H", raw[6:8])[0]
        return f"{ip}:{val}"
    if rd_type == 2:
        asn, val = struct.unpack("!IH", raw[2:8])
        return f"{asn}:{val}"
    return raw.hex()


def decode_evpn_vni(label_bytes: bytes) -> int:
    """Decode 3-byte EVPN MPLS label field into 24-bit VNI (RFC 7432 / FRR)."""
    if len(label_bytes) != 3:
        return 0
    b0, b1, b2 = label_bytes
    # RFC 8365 / FRR encodes VNI in the upper 20 bits (or raw 24-bit if non-shifted).
    # Standard MPLS-label-encoded VNI puts VNI << 4 (with optional BoS bit 0x01 in b2).
    if (b2 & 0x0E) == 0 and ((b0 << 12) | (b1 << 4) | (b2 >> 4)) > 0:
        return (b0 << 12) | (b1 << 4) | (b2 >> 4)
    return (b0 << 16) | (b1 << 8) | b2


def encode_evpn_vni(vni: int, bos: bool = True) -> bytes:
    """Encode a 20-bit VNI into a 3-byte EVPN MPLS label field (RFC 8365 / FRR)."""
    val = ((vni & 0xFFFFF) << 4) | (0x01 if bos else 0x00)
    return bytes([(val >> 16) & 0xFF, (val >> 8) & 0xFF, val & 0xFF])


def _decode_ipv4_prefixes(buf: bytes) -> List[str]:
    prefixes: List[str] = []
    pos = 0
    n = len(buf)
    while pos < n:
        plen = buf[pos]
        pos += 1
        nbytes = (plen + 7) // 8
        if plen > 32 or pos + nbytes > n:
            break
        raw_ip = buf[pos : pos + nbytes].ljust(4, b"\x00")
        pos += nbytes
        ip_str = socket.inet_ntop(socket.AF_INET, raw_ip)
        prefixes.append(f"{ip_str}/{plen}")
    return prefixes


def _decode_ipv6_prefixes(buf: bytes) -> List[str]:
    prefixes: List[str] = []
    pos = 0
    n = len(buf)
    while pos < n:
        plen = buf[pos]
        pos += 1
        nbytes = (plen + 7) // 8
        if plen > 128 or pos + nbytes > n:
            break
        raw_ip = buf[pos : pos + nbytes].ljust(16, b"\x00")
        pos += nbytes
        ip_str = socket.inet_ntop(socket.AF_INET6, raw_ip)
        prefixes.append(f"{ip_str}/{plen}")
    return prefixes


def _parse_extended_communities(raw: bytes) -> Tuple[Optional[str], List[str]]:
    """Extract EVPN Router MAC (0x06:0x03) and Route Targets from ExtComm attribute."""
    rmac: Optional[str] = None
    rts: List[str] = []
    for off in range(0, len(raw) - (len(raw) % 8), 8):
        ec = raw[off : off + 8]
        ec_type, ec_sub = ec[0], ec[1]
        if ec_type == 0x06 and ec_sub == 0x03:
            rmac = normalize_mac(":".join(f"{b:02x}" for b in ec[2:8]))
        elif ec_sub == 0x02 and ec_type in (0x00, 0x01, 0x02):
            if ec_type == 0x00:
                asn, val = struct.unpack("!HI", ec[2:8])
                rts.append(f"{asn}:{val}")
            elif ec_type == 0x01:
                ip = socket.inet_ntop(socket.AF_INET, ec[2:6])
                val = struct.unpack("!H", ec[6:8])[0]
                rts.append(f"{ip}:{val}")
            elif ec_type == 0x02:
                asn, val = struct.unpack("!IH", ec[2:8])
                rts.append(f"{asn}:{val}")
    return rmac, rts


def parse_evpn_nlri(
    buf: bytes,
    action: str,
    ts_ns: int,
    is_loc_rib: bool,
    next_hop: Optional[str],
    rmac: Optional[str],
    route_targets: Sequence[str],
    peer_bgp_id: str,
) -> List[BMPRouteDelta]:
    """Parse AFI=25/SAFI=70 EVPN NLRI TLV stream (Type-2, Type-3, Type-5)."""
    deltas: List[BMPRouteDelta] = []
    pos = 0
    n = len(buf)
    rt_tuple = tuple(route_targets)

    while pos + 2 <= n:
        rtype = buf[pos]
        rlen = buf[pos + 1]
        pos += 2
        if pos + rlen > n:
            break
        val = buf[pos : pos + rlen]
        pos += rlen

        if rtype == EVPNRouteType.MAC_IP_ADVERTISEMENT and len(val) >= 33:
            rd = decode_rd(val[0:8])
            esi = val[8:18].hex()
            eth_tag = struct.unpack("!I", val[18:22])[0]
            mac_len_bits = val[22]
            mac_bytes_len = mac_len_bits // 8 if mac_len_bits % 8 == 0 else 6
            off = 23
            if off + mac_bytes_len + 1 > len(val):
                continue
            mac_str = normalize_mac(":".join(f"{b:02x}" for b in val[off : off + mac_bytes_len]))
            off += mac_bytes_len
            ip_len_bits = val[off]
            off += 1
            ip_bytes_len = ip_len_bits // 8
            ip_str: Optional[str] = None
            if ip_bytes_len == 4 and off + 4 <= len(val):
                ip_str = socket.inet_ntop(socket.AF_INET, val[off : off + 4])
            elif ip_bytes_len == 16 and off + 16 <= len(val):
                ip_str = socket.inet_ntop(socket.AF_INET6, val[off : off + 16])
            off += ip_bytes_len

            l2_vni = decode_evpn_vni(val[off : off + 3]) if off + 3 <= len(val) else 0
            off += 3
            l3_vni = decode_evpn_vni(val[off : off + 3]) if off + 3 <= len(val) else 0

            deltas.append(
                BMPRouteDelta(
                    timestamp_ns=ts_ns,
                    action=action,
                    family="evpn_type2",
                    is_loc_rib=is_loc_rib,
                    rd=rd,
                    esi=esi,
                    eth_tag=eth_tag,
                    mac=mac_str,
                    ip=normalize_ip(ip_str),
                    vni=l2_vni,
                    l3_vni=l3_vni,
                    next_hop=normalize_ip(next_hop),
                    rmac=rmac,
                    route_targets=rt_tuple,
                    peer_bgp_id=peer_bgp_id,
                )
            )

        elif rtype == EVPNRouteType.INCLUSIVE_MULTICAST_ETHERNET_TAG and len(val) >= 17:
            rd = decode_rd(val[0:8])
            eth_tag = struct.unpack("!I", val[8:12])[0]
            ip_len_bits = val[12]
            ip_bytes_len = ip_len_bits // 8
            orig_ip: Optional[str] = None
            if ip_bytes_len == 4 and 13 + 4 <= len(val):
                orig_ip = socket.inet_ntop(socket.AF_INET, val[13:17])
            elif ip_bytes_len == 16 and 13 + 16 <= len(val):
                orig_ip = socket.inet_ntop(socket.AF_INET6, val[13:29])
            deltas.append(
                BMPRouteDelta(
                    timestamp_ns=ts_ns,
                    action=action,
                    family="evpn_type3",
                    is_loc_rib=is_loc_rib,
                    rd=rd,
                    eth_tag=eth_tag,
                    ip=normalize_ip(orig_ip),
                    next_hop=normalize_ip(next_hop or orig_ip),
                    rmac=rmac,
                    route_targets=rt_tuple,
                    peer_bgp_id=peer_bgp_id,
                )
            )

        elif rtype == EVPNRouteType.IP_PREFIX and len(val) in (34, 58):
            rd = decode_rd(val[0:8])
            esi = val[8:18].hex()
            eth_tag = struct.unpack("!I", val[18:22])[0]
            ip_plen = val[22]
            if len(val) == 34:
                ip_str = socket.inet_ntop(socket.AF_INET, val[23:27])
                gw_str = socket.inet_ntop(socket.AF_INET, val[27:31])
                l3_vni = decode_evpn_vni(val[31:34])
            else:
                ip_str = socket.inet_ntop(socket.AF_INET6, val[23:39])
                gw_str = socket.inet_ntop(socket.AF_INET6, val[39:55])
                l3_vni = decode_evpn_vni(val[55:58])

            deltas.append(
                BMPRouteDelta(
                    timestamp_ns=ts_ns,
                    action=action,
                    family="evpn_type5",
                    is_loc_rib=is_loc_rib,
                    rd=rd,
                    esi=esi,
                    eth_tag=eth_tag,
                    prefix=f"{ip_str}/{ip_plen}",
                    gw_ip=normalize_ip(gw_str),
                    vni=l3_vni,
                    l3_vni=l3_vni,
                    next_hop=normalize_ip(next_hop),
                    rmac=rmac,
                    route_targets=rt_tuple,
                    peer_bgp_id=peer_bgp_id,
                )
            )

    return deltas


def parse_bgp_update(
    pdu: bytes,
    ts_ns: int,
    is_loc_rib: bool,
    peer_bgp_id: str = "",
) -> List[BMPRouteDelta]:
    """Parse a raw BGP UPDATE PDU (including 19-byte BGP header)."""
    if len(pdu) < BGP_HEADER_LEN + 4:
        return []
    if pdu[:16] != BGP_MARKER:
        return []
    bgp_len, bgp_type = struct.unpack("!HB", pdu[16:19])
    if bgp_type != BGPMessageType.UPDATE or bgp_len > len(pdu):
        return []

    body = pdu[19:bgp_len]
    pos = 0
    if pos + 2 > len(body):
        return []
    withdrawn_len = struct.unpack("!H", body[pos : pos + 2])[0]
    pos += 2
    if pos + withdrawn_len + 2 > len(body):
        return []
    withdrawn_v4 = _decode_ipv4_prefixes(body[pos : pos + withdrawn_len])
    pos += withdrawn_len

    total_attr_len = struct.unpack("!H", body[pos : pos + 2])[0]
    pos += 2
    if pos + total_attr_len > len(body):
        return []
    attr_end = pos + total_attr_len

    ipv4_nh: Optional[str] = None
    rmac: Optional[str] = None
    route_targets: List[str] = []
    mp_reach_blocks: List[Tuple[int, int, Optional[str], bytes]] = []
    mp_unreach_blocks: List[Tuple[int, int, bytes]] = []

    while pos + 2 <= attr_end:
        flags = body[pos]
        code = body[pos + 1]
        pos += 2
        ext_len = bool(flags & 0x10)
        if ext_len:
            if pos + 2 > attr_end:
                break
            alen = struct.unpack("!H", body[pos : pos + 2])[0]
            pos += 2
        else:
            if pos + 1 > attr_end:
                break
            alen = body[pos]
            pos += 1
        if pos + alen > attr_end:
            break
        aval = body[pos : pos + alen]
        pos += alen

        if code == BGPAttrType.NEXT_HOP and len(aval) == 4:
            ipv4_nh = socket.inet_ntop(socket.AF_INET, aval)
        elif code == BGPAttrType.EXTENDED_COMMUNITIES:
            parsed_rmac, parsed_rts = _parse_extended_communities(aval)
            if parsed_rmac:
                rmac = parsed_rmac
            route_targets.extend(parsed_rts)
        elif code == BGPAttrType.MP_REACH_NLRI and len(aval) >= 5:
            afi, safi, nh_len = struct.unpack("!HBB", aval[:4])
            nh_off = 4
            if nh_off + nh_len + 1 <= len(aval):
                nh_bytes = aval[nh_off : nh_off + nh_len]
                mp_nh: Optional[str] = None
                if nh_len == 4:
                    mp_nh = socket.inet_ntop(socket.AF_INET, nh_bytes)
                elif nh_len >= 16:
                    mp_nh = socket.inet_ntop(socket.AF_INET6, nh_bytes[:16])
                nlri_bytes = aval[nh_off + nh_len + 1 :]
                mp_reach_blocks.append((afi, safi, mp_nh, nlri_bytes))
        elif code == BGPAttrType.MP_UNREACH_NLRI and len(aval) >= 3:
            afi, safi = struct.unpack("!HB", aval[:3])
            mp_unreach_blocks.append((afi, safi, aval[3:]))

    nlri_v4 = _decode_ipv4_prefixes(body[attr_end:])
    deltas: List[BMPRouteDelta] = []

    for pfx in withdrawn_v4:
        deltas.append(
            BMPRouteDelta(
                timestamp_ns=ts_ns,
                action="withdraw",
                family="ipv4_unicast",
                is_loc_rib=is_loc_rib,
                prefix=pfx,
                peer_bgp_id=peer_bgp_id,
            )
        )

    for pfx in nlri_v4:
        deltas.append(
            BMPRouteDelta(
                timestamp_ns=ts_ns,
                action="announce",
                family="ipv4_unicast",
                is_loc_rib=is_loc_rib,
                prefix=pfx,
                next_hop=normalize_ip(ipv4_nh),
                route_targets=tuple(route_targets),
                peer_bgp_id=peer_bgp_id,
            )
        )

    for afi, safi, mp_nh, nlri_bytes in mp_reach_blocks:
        if afi == AFI_L2VPN and safi == SAFI_EVPN:
            deltas.extend(
                parse_evpn_nlri(
                    nlri_bytes,
                    action="announce",
                    ts_ns=ts_ns,
                    is_loc_rib=is_loc_rib,
                    next_hop=mp_nh or ipv4_nh,
                    rmac=rmac,
                    route_targets=route_targets,
                    peer_bgp_id=peer_bgp_id,
                )
            )
        elif afi == AFI_IPV4 and safi == SAFI_UNICAST:
            for pfx in _decode_ipv4_prefixes(nlri_bytes):
                deltas.append(
                    BMPRouteDelta(
                        timestamp_ns=ts_ns,
                        action="announce",
                        family="ipv4_unicast",
                        is_loc_rib=is_loc_rib,
                        prefix=pfx,
                        next_hop=normalize_ip(mp_nh or ipv4_nh),
                        peer_bgp_id=peer_bgp_id,
                    )
                )
        elif afi == AFI_IPV6 and safi == SAFI_UNICAST:
            for pfx in _decode_ipv6_prefixes(nlri_bytes):
                deltas.append(
                    BMPRouteDelta(
                        timestamp_ns=ts_ns,
                        action="announce",
                        family="ipv6_unicast",
                        is_loc_rib=is_loc_rib,
                        prefix=pfx,
                        next_hop=normalize_ip(mp_nh),
                        peer_bgp_id=peer_bgp_id,
                    )
                )

    for afi, safi, unreach_bytes in mp_unreach_blocks:
        if afi == AFI_L2VPN and safi == SAFI_EVPN:
            deltas.extend(
                parse_evpn_nlri(
                    unreach_bytes,
                    action="withdraw",
                    ts_ns=ts_ns,
                    is_loc_rib=is_loc_rib,
                    next_hop=None,
                    rmac=None,
                    route_targets=(),
                    peer_bgp_id=peer_bgp_id,
                )
            )
        elif afi == AFI_IPV4 and safi == SAFI_UNICAST:
            for pfx in _decode_ipv4_prefixes(unreach_bytes):
                deltas.append(
                    BMPRouteDelta(
                        timestamp_ns=ts_ns,
                        action="withdraw",
                        family="ipv4_unicast",
                        is_loc_rib=is_loc_rib,
                        prefix=pfx,
                        peer_bgp_id=peer_bgp_id,
                    )
                )
        elif afi == AFI_IPV6 and safi == SAFI_UNICAST:
            for pfx in _decode_ipv6_prefixes(unreach_bytes):
                deltas.append(
                    BMPRouteDelta(
                        timestamp_ns=ts_ns,
                        action="withdraw",
                        family="ipv6_unicast",
                        is_loc_rib=is_loc_rib,
                        prefix=pfx,
                        peer_bgp_id=peer_bgp_id,
                    )
                )

    return deltas


def parse_per_peer_header(raw: bytes) -> BMPPerPeerHeader:
    """Parse 42-byte RFC 7854 / RFC 9069 Per-Peer Header."""
    if len(raw) < BMP_PER_PEER_HDR_LEN:
        raise ValueError(f"Short BMP Per-Peer Header: {len(raw)} bytes")
    peer_type, peer_flags = struct.unpack("!BB", raw[0:2])
    rd_str = decode_rd(raw[2:10])
    addr_raw = raw[10:26]
    if (peer_flags & 0x80) and peer_type != BMPPeerType.LOC_RIB_INSTANCE:
        peer_addr = socket.inet_ntop(socket.AF_INET6, addr_raw)
    else:
        peer_addr = socket.inet_ntop(socket.AF_INET, addr_raw[12:16])
    peer_as = struct.unpack("!I", raw[26:30])[0]
    peer_bgp_id = socket.inet_ntop(socket.AF_INET, raw[30:34])
    ts_sec, ts_usec = struct.unpack("!II", raw[34:42])
    return BMPPerPeerHeader(
        peer_type=peer_type,
        peer_flags=peer_flags,
        peer_distinguisher=rd_str,
        peer_address=peer_addr,
        peer_as=peer_as,
        peer_bgp_id=peer_bgp_id,
        timestamp_sec=ts_sec,
        timestamp_usec=ts_usec,
    )


@dataclass
class ParsedBMPFrame:
    msg_type: int
    timestamp_ns: int
    per_peer: Optional[BMPPerPeerHeader] = None
    deltas: List[BMPRouteDelta] = field(default_factory=list)
    raw_body: bytes = b""


def parse_bmp_frame(frame: bytes, ts_ns: Optional[int] = None) -> ParsedBMPFrame:
    """Parse a single complete BMP v3 binary frame."""
    stamp = ts_ns if ts_ns is not None else monotonic_ns()
    if len(frame) < BMP_COMMON_HDR_LEN:
        raise ValueError(f"Truncated BMP frame: {len(frame)} bytes")
    version, length, msg_type = struct.unpack("!BIB", frame[:BMP_COMMON_HDR_LEN])
    if version != BMP_VERSION:
        raise ValueError(f"Unsupported BMP version: {version}")
    if length < BMP_COMMON_HDR_LEN or length > len(frame):
        raise ValueError(f"Invalid BMP frame length {length} for buffer {len(frame)}")

    body = frame[BMP_COMMON_HDR_LEN:length]
    if msg_type == BMPMessageType.ROUTE_MONITORING:
        if len(body) < BMP_PER_PEER_HDR_LEN:
            raise ValueError("Short Route Monitoring body")
        pph = parse_per_peer_header(body[:BMP_PER_PEER_HDR_LEN])
        bgp_pdu = body[BMP_PER_PEER_HDR_LEN:]
        deltas = parse_bgp_update(
            bgp_pdu,
            ts_ns=stamp,
            is_loc_rib=pph.is_loc_rib,
            peer_bgp_id=pph.peer_bgp_id,
        )
        return ParsedBMPFrame(
            msg_type=msg_type,
            timestamp_ns=stamp,
            per_peer=pph,
            deltas=deltas,
            raw_body=body,
        )

    if msg_type in (
        BMPMessageType.STATISTICS_REPORT,
        BMPMessageType.PEER_DOWN,
        BMPMessageType.PEER_UP,
    ) and len(body) >= BMP_PER_PEER_HDR_LEN:
        pph = parse_per_peer_header(body[:BMP_PER_PEER_HDR_LEN])
        return ParsedBMPFrame(msg_type=msg_type, timestamp_ns=stamp, per_peer=pph, raw_body=body)

    return ParsedBMPFrame(msg_type=msg_type, timestamp_ns=stamp, raw_body=body)


class BMPStreamDecoder:
    """Incremental byte-stream reassembler for TCP BMP v3 feeds."""

    def __init__(self) -> None:
        self._buf = bytearray()

    def feed(self, chunk: bytes, ts_ns: Optional[int] = None) -> List[ParsedBMPFrame]:
        self._buf.extend(chunk)
        frames: List[ParsedBMPFrame] = []
        while len(self._buf) >= BMP_COMMON_HDR_LEN:
            version, length, _ = struct.unpack("!BIB", self._buf[:BMP_COMMON_HDR_LEN])
            if version != BMP_VERSION or length < BMP_COMMON_HDR_LEN:
                # Resynchronize by discarding one byte on framing corruption
                del self._buf[:1]
                continue
            if len(self._buf) < length:
                break
            raw = bytes(self._buf[:length])
            del self._buf[:length]
            frames.append(parse_bmp_frame(raw, ts_ns=ts_ns))
        return frames


DeltaCallback = Callable[[BMPRouteDelta], Optional[Awaitable[None]]]


class BMPCollectorServer:
    """Async TCP server collecting RFC 9069 BMP Loc-RIB streams from bgpd."""

    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 11019,
        on_delta: Optional[DeltaCallback] = None,
        loc_rib_only: bool = True,
    ) -> None:
        self.host = host
        self.port = port
        self.on_delta = on_delta
        self.loc_rib_only = loc_rib_only
        self._server: Optional[asyncio.AbstractServer] = None
        self._writers: set[asyncio.StreamWriter] = set()
        self.frames_received: int = 0
        self.deltas_received: int = 0
        self.loc_rib_deltas: int = 0
        self.connected_peers: set[str] = set()
        self.peer_msg_counts: Dict[str, Dict[str, int]] = {}
        self.recent_deltas: List[BMPRouteDelta] = []

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle_client, self.host, self.port)

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            for w in list(self._writers):
                w.close()
            try:
                await asyncio.wait_for(self._server.wait_closed(), timeout=2.0)
            except asyncio.TimeoutError:
                pass
            self._server = None

    @property
    def bound_port(self) -> int:
        if self._server and self._server.sockets:
            return int(self._server.sockets[0].getsockname()[1])
        return self.port

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        self._writers.add(writer)
        peername = writer.get_extra_info("peername")
        peer_ip = str(peername[0]) if peername else "unknown"
        self.connected_peers.add(peer_ip)
        pcounts = self.peer_msg_counts.setdefault(peer_ip, {})
        decoder = BMPStreamDecoder()
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                stamp = monotonic_ns()
                for frame in decoder.feed(data, ts_ns=stamp):
                    self.frames_received += 1
                    mname = BMPMessageType(frame.msg_type).name if frame.msg_type in BMPMessageType._value2member_map_ else str(frame.msg_type)
                    pcounts[mname] = pcounts.get(mname, 0) + 1
                    if frame.per_peer and frame.per_peer.is_loc_rib:
                        pcounts["loc_rib_frames"] = pcounts.get("loc_rib_frames", 0) + 1
                    for delta in frame.deltas:
                        self.deltas_received += 1
                        if delta.is_loc_rib:
                            self.loc_rib_deltas += 1
                        if self.loc_rib_only and not delta.is_loc_rib:
                            continue
                        pcounts[f"{delta.family}_{delta.action}"] = pcounts.get(f"{delta.family}_{delta.action}", 0) + 1
                        self.recent_deltas.append(delta)
                        if self.on_delta is not None:
                            res = self.on_delta(delta)
                            if asyncio.iscoroutine(res):
                                await res
        except (ConnectionResetError, asyncio.CancelledError):
            pass
        finally:
            self._writers.discard(writer)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


class FRRControlStateSync:
    """Bootstrap and cross-check helper using FRR vtysh JSON snapshots."""

    def __init__(self, container: Optional[str] = None, timeout_sec: float = 10.0) -> None:
        self.container = container
        self.timeout_sec = timeout_sec

    def _run_vtysh_json(self, cmd: str) -> Dict[str, Any]:
        argv = ["vtysh", "-c", cmd]
        if self.container:
            argv = ["docker", "exec", self.container, *argv]
        out = subprocess.check_output(argv, text=True, timeout=self.timeout_sec)
        return json.loads(out) if out.strip() else {}

    def snapshot_underlay_ipv4(self) -> List[BMPRouteDelta]:
        """Parse `show bgp ipv4 unicast json` into BMPRouteDelta records."""
        ts_ns = monotonic_ns()
        data = self._run_vtysh_json("show bgp ipv4 unicast json")
        return self.parse_vtysh_ipv4_json(data, ts_ns=ts_ns)

    def snapshot_evpn(self) -> List[BMPRouteDelta]:
        """Parse `show bgp l2vpn evpn route json` into BMPRouteDelta records."""
        ts_ns = monotonic_ns()
        data = self._run_vtysh_json("show bgp l2vpn evpn route json")
        return self.parse_vtysh_evpn_json(data, ts_ns=ts_ns)

    @staticmethod
    def parse_vtysh_ipv4_json(data: Dict[str, Any], ts_ns: Optional[int] = None) -> List[BMPRouteDelta]:
        stamp = ts_ns if ts_ns is not None else monotonic_ns()
        deltas: List[BMPRouteDelta] = []
        routes = data.get("routes", {})
        for prefix, paths in routes.items():
            for path in paths:
                if not (path.get("bestpath") or path.get("multipath")):
                    continue
                for nh in path.get("nexthops", []):
                    ip = normalize_ip(nh.get("ip"))
                    if ip:
                        deltas.append(
                            BMPRouteDelta(
                                timestamp_ns=stamp,
                                action="announce",
                                family="ipv4_unicast",
                                is_loc_rib=True,
                                prefix=prefix,
                                next_hop=ip,
                            )
                        )
        return deltas

    @staticmethod
    def parse_vtysh_evpn_json(data: Dict[str, Any], ts_ns: Optional[int] = None) -> List[BMPRouteDelta]:
        stamp = ts_ns if ts_ns is not None else monotonic_ns()
        deltas: List[BMPRouteDelta] = []
        for rd, rd_body in data.items():
            if not isinstance(rd_body, dict):
                continue
            for pfx_str, pfx_body in rd_body.items():
                if not isinstance(pfx_body, dict) or not pfx_str.startswith("["):
                    continue
                for pgroup in pfx_body.get("paths", []):
                    plist = pgroup if isinstance(pgroup, list) else [pgroup]
                    for path in plist:
                        if not isinstance(path, dict) or not path.get("valid", True):
                            continue
                        extcomm = path.get("extendedCommunity", {}).get("string", "")
                        rmac: Optional[str] = None
                        rts: List[str] = []
                        rt_vni = 0
                        for tok in extcomm.split():
                            if tok.startswith("Rmac:"):
                                rmac = normalize_mac(tok.split(":", 1)[1])
                            elif tok.startswith("RT:"):
                                rt_str = tok.split(":", 1)[1]
                                rts.append(rt_str)
                                if ":" in rt_str:
                                    try:
                                        rt_vni = int(rt_str.rsplit(":", 1)[1])
                                    except ValueError:
                                        pass
                        nh_ip: Optional[str] = None
                        for nh in path.get("nexthops", []):
                            if nh.get("ip"):
                                nh_ip = normalize_ip(nh["ip"])
                                break
                        rtype = path.get("routeType")
                        if rtype == 2 or pfx_str.startswith("[2]:"):
                            parts = [p.strip("[]") for p in pfx_str.split("]:[")]
                            mac = normalize_mac(path.get("mac") or (parts[3] if len(parts) > 3 else None))
                            ip = normalize_ip(path.get("ip") or (parts[5] if len(parts) > 5 else None))
                            vni = int(path.get("vni", 0) or rt_vni or 0)
                            l3vni = int(path.get("l3vni", 0) or 0)
                            deltas.append(
                                BMPRouteDelta(
                                    timestamp_ns=stamp,
                                    action="announce",
                                    family="evpn_type2",
                                    is_loc_rib=True,
                                    rd=rd,
                                    mac=mac,
                                    ip=ip,
                                    vni=vni,
                                    l3_vni=l3vni,
                                    next_hop=nh_ip,
                                    rmac=rmac,
                                    route_targets=tuple(rts),
                                )
                            )
                        elif rtype == 3 or pfx_str.startswith("[3]:"):
                            parts = [p.strip("[]") for p in pfx_str.split("]:[")]
                            ip = normalize_ip(path.get("ip") or (parts[3] if len(parts) > 3 else nh_ip))
                            vni = int(path.get("vni", 0) or rt_vni or 0)
                            deltas.append(
                                BMPRouteDelta(
                                    timestamp_ns=stamp,
                                    action="announce",
                                    family="evpn_type3",
                                    is_loc_rib=True,
                                    rd=rd,
                                    ip=ip,
                                    vni=vni,
                                    next_hop=nh_ip or ip,
                                    rmac=rmac,
                                    route_targets=tuple(rts),
                                )
                            )
                        elif rtype == 5 or pfx_str.startswith("[5]:"):
                            parts = [p.strip("[]") for p in pfx_str.split("]:[")]
                            plen = str(
                                path.get("ipLen")
                                if path.get("ipLen") is not None
                                else (parts[2] if len(parts) > 2 else "32")
                            )
                            ip_net = path.get("ip") or (parts[3] if len(parts) > 3 else "0.0.0.0")
                            prefix = f"{ipaddress.ip_address(ip_net)}/{plen}"
                            vni = int(path.get("vni", 0) or path.get("l3vni", 0) or rt_vni or 0)
                            deltas.append(
                                BMPRouteDelta(
                                    timestamp_ns=stamp,
                                    action="announce",
                                    family="evpn_type5",
                                    is_loc_rib=True,
                                    rd=rd,
                                    prefix=prefix,
                                    vni=vni,
                                    l3_vni=vni,
                                    next_hop=nh_ip,
                                    rmac=rmac,
                                    route_targets=tuple(rts),
                                )
                            )
        return deltas

    def snapshot_evpn_vnis(self) -> Dict[int, Dict[str, Any]]:
        """Parse `show evpn vni json` into vni -> metadata mapping."""
        data = self._run_vtysh_json("show evpn vni json")
        out: Dict[int, Dict[str, Any]] = {}
        for k, v in data.items():
            if isinstance(v, dict):
                try:
                    out[int(v.get("vni", k))] = v
                except (ValueError, TypeError):
                    pass
        return out

    def snapshot_vrf_ipv4(self, vrf: str) -> List[BMPRouteDelta]:
        """Parse `show bgp vrf <vrf> ipv4 unicast json` for VRF-scoped Loc-RIB."""
        ts_ns = monotonic_ns()
        data = self._run_vtysh_json(f"show bgp vrf {vrf} ipv4 unicast json")
        deltas = self.parse_vtysh_ipv4_json(data, ts_ns=ts_ns)
        return [
            BMPRouteDelta(
                timestamp_ns=d.timestamp_ns,
                action=d.action,
                family=d.family,
                is_loc_rib=True,
                prefix=d.prefix,
                next_hop=d.next_hop,
                vrf_hint=vrf,
            )
            for d in deltas
        ]
