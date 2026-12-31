"""Control-plane state (from bgpd) and derivation of expected forwarding state.

Authoritative source: bgpd's Loc-RIB, read over its vty UNIX socket (the same
interface vtysh uses):
  * `show bgp l2vpn evpn route detail json`  (best paths, EVPN types 2/3/5)
  * `show bgp ipv4 unicast json`             (best + multipath underlay paths)
plus zebra's `show vrf vni json` / `show evpn vni json` for VRF<->VNI facts.
BMP is used only as a change trigger: with FRR 10.7.1 and only loc-rib
monitored, most EVPN advertisements and withdrawals were not delivered (see
scripts/bmp_reliability.py), so BMP deltas are not trusted as state.

Forwarding keys (same key space for kernel and ASIC_DB observers):
  ("route", vrf, prefix)   -> ("vxlan", vtep, rmac, l3vni)
  ("underlay", vtep)       -> ("ecmp", (nexthop, ...))
  ("fdb", l2vni, mac)      -> ("vtep", ip)
  ("flood", l2vni, vtep)   -> ("present",)
  ("rmac", l3vni, vtep)    -> ("mac", rmac)            (Linux kernel only)
  ("neigh", l2vni, ip)     -> ("mac", mac)             (Linux kernel only)
Expected values are *sets* of acceptable values.
"""
from __future__ import annotations

import json
import re
import socket
import time
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, Mapping, Optional, Set, Tuple

from .bmp import Attrs, EvpnKey

try:  # parses the large EVPN tables several times faster than json
    from orjson import loads as json_loads
except ImportError:
    json_loads = json.loads

Key = Tuple
Value = Tuple
Expected = Dict[Key, FrozenSet[Value]]

KERNEL_KINDS = ("route", "underlay", "fdb", "flood", "rmac", "neigh")
ASIC_KINDS = ("route", "underlay", "fdb", "flood")
EVPN_CMD = "show bgp l2vpn evpn route detail json"
IPV4_CMD = "show bgp ipv4 unicast json"


@dataclass
class LocalConfig:
    """Facts about this VTEP that are needed to interpret BGP state."""

    local_vtep: str
    l3vni_to_vrf: Dict[int, str]
    l2vnis: Set[int]


@dataclass
class ControlState:
    evpn: Dict[EvpnKey, Attrs] = field(default_factory=dict)
    ipv4: Dict[str, Tuple[str, ...]] = field(default_factory=dict)  # prefix -> ECMP next hops


class Vty:
    """Minimal client of an FRR daemon vty socket (command NUL; reply NUL NUL NUL status)."""

    def __init__(self, path: str, timeout: float = 3.0) -> None:
        self.path, self.timeout = path, timeout
        self.sock: Optional[socket.socket] = None

    def _raw(self, command: str) -> str:
        self.sock.sendall(command.encode() + b"\0")
        buf = bytearray()
        while not (len(buf) >= 4 and buf[-4:-1] == b"\0\0\0"):
            chunk = self.sock.recv(1 << 17)
            if not chunk:
                raise ConnectionError(f"{self.path} closed")
            buf += chunk
        if buf[-1] != 0:
            raise RuntimeError(f"{command!r} failed with status {buf[-1]}")
        return buf[:-4].decode()

    def json(self, command: str) -> dict:
        try:
            if self.sock is None:
                self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.sock.settimeout(self.timeout)
                self.sock.connect(self.path)
                self._raw("enable")
            return json_loads(self._raw(command))
        except Exception:
            self.close()
            raise

    def close(self) -> None:
        if self.sock is not None:
            self.sock.close()
            self.sock = None


def vty_for(pid: int, daemon: str) -> Vty:
    return Vty(f"/proc/{pid}/root/run/frr/{daemon}.vty")


def read_local_config(zebra: Vty, timeout: float = 600.0) -> LocalConfig:
    """Wait for the leaf's EVPN VNIs: after a cold boot they can appear late (or never,
    in which case only this leaf's sidecar fails)."""
    end = time.monotonic() + timeout
    while True:
        vnis = zebra.json("show evpn vni json")
        l2 = {int(v["vni"]) for v in vnis.values() if isinstance(v, dict) and v.get("type") == "L2"}
        if l2 or time.monotonic() > end:
            break
        time.sleep(1.0)
    vtep = zebra.json(f"show evpn vni {min(l2)} json")["vtepIp"]
    vrfs = zebra.json("show vrf vni json")["vrfs"]
    return LocalConfig(vtep, {int(v["vni"]): v["vrf"] for v in vrfs if v.get("vni")}, l2)


def read_control(bgpd: Vty) -> ControlState:
    return ControlState(evpn_from_json(bgpd.json(EVPN_CMD)), underlay_from_json(bgpd.json(IPV4_CMD)))


def evpn_from_json(doc: Mapping) -> Dict[EvpnKey, Attrs]:
    out: Dict[EvpnKey, Attrs] = {}
    for rd, block in doc.items():
        if not isinstance(block, dict) or ":" not in rd:
            continue
        for _pfx, route in block.items():
            if not isinstance(route, dict) or "paths" not in route:
                continue
            best = None
            for group in route["paths"]:
                for p in group if isinstance(group, list) else [group]:
                    bp = p.get("bestpath")
                    if bp is True or (isinstance(bp, dict) and bp.get("overall")):
                        best = p
            if best is None:
                continue
            rtype = int(route.get("routeType", 0))
            etag = int(route.get("ethTag", 0))
            ecom = (best.get("extendedCommunity") or {}).get("string", "")
            rmac = re.search(r"Rmac:([0-9a-fA-F:]{17})", ecom)
            rts = tuple(re.findall(r"RT:(\S+)", ecom))
            vnis = tuple(int(v) for v in str(best.get("vni", "")).split("/") if v)
            if rtype == 2:
                ip = route.get("ip")
                key = EvpnKey(rd, 2, etag, mac=route["mac"].lower(), ip=ip.lower() if ip else None)
            elif rtype == 3:
                key = EvpnKey(rd, 3, etag, ip=route["ip"])
                if not vnis:
                    pmsi = best.get("pmsi") or {}
                    vnis = (int(pmsi["label"]),) if "label" in pmsi else tuple(
                        int(rt.split(":")[1]) for rt in rts[:1])
            elif rtype == 5:
                key = EvpnKey(rd, 5, etag, ip=route["ip"], plen=int(route["ipLen"]))
            else:
                continue
            nhs = best.get("nexthops") or []
            nh = next((n["ip"] for n in nhs if n.get("used")), nhs[0]["ip"] if nhs else None)
            out[key] = Attrs(nh, vnis, rmac.group(1).lower() if rmac else None, rts)
    return out


def underlay_from_json(doc: Mapping) -> Dict[str, Tuple[str, ...]]:
    """ECMP set = next hops of the best path and every path bgpd marked multipath."""
    out: Dict[str, Tuple[str, ...]] = {}
    for prefix, paths in (doc.get("routes") or {}).items():
        nhs = sorted({n["ip"] for p in paths if p.get("valid") and (p.get("bestpath") or p.get("multipath"))
                      for n in p.get("nexthops", [])[:1] if n.get("ip") not in (None, "0.0.0.0")})
        if nhs:
            out[prefix] = tuple(nhs)
    return out


def derive_expected(state: ControlState, cfg: LocalConfig, known_vteps: Optional[Set[str]] = None) -> Expected:
    """Expected forwarding state. `known_vteps` accumulates every VTEP ever seen so the
    underlay route to a VTEP stays checked after its EVPN routes are withdrawn."""
    exp: Dict[Key, Set[Value]] = {}

    def add(key: Key, value: Value) -> None:
        exp.setdefault(key, set()).add(value)

    local_routes: Set[Tuple[str, str]] = set()
    local_macs: Set[Tuple[int, str]] = set()
    local_ips: Set[Tuple[int, str]] = set()
    for k, a in state.evpn.items():
        if a.next_hop != cfg.local_vtep:
            continue
        if k.rtype == 5:
            vrf = cfg.l3vni_to_vrf.get(a.vnis[0]) if a.vnis else None
            if vrf:
                local_routes.add((vrf, f"{k.ip}/{k.plen}"))
        elif k.rtype == 2:
            if a.vnis:
                local_macs.add((a.vnis[0], k.mac))
                if k.ip:
                    local_ips.add((a.vnis[0], k.ip))
            if k.ip and len(a.vnis) > 1 and a.vnis[1] in cfg.l3vni_to_vrf:
                local_routes.add((cfg.l3vni_to_vrf[a.vnis[1]], f"{k.ip}/32"))

    vteps: Set[str] = set()
    for k, a in state.evpn.items():
        nh = a.next_hop
        if nh is None or nh == cfg.local_vtep:
            continue
        if k.rtype == 3:
            if a.vnis and a.vnis[0] in cfg.l2vnis:
                add(("flood", a.vnis[0], nh), ("present",))
                vteps.add(nh)
            continue
        if k.rtype == 5:
            l3 = a.vnis[0] if a.vnis else 0
            vrf = cfg.l3vni_to_vrf.get(l3)
            if vrf and ":" not in k.ip:
                prefix = f"{k.ip}/{k.plen}"
                if (vrf, prefix) not in local_routes:
                    add(("route", vrf, prefix), ("vxlan", nh, a.rmac, l3))
                    add(("rmac", l3, nh), ("mac", a.rmac))
                    vteps.add(nh)
            continue
        if k.rtype == 2 and a.vnis:
            l2 = a.vnis[0]
            ipv4 = k.ip if k.ip and ":" not in k.ip else None
            if l2 in cfg.l2vnis and (l2, k.mac) not in local_macs:
                add(("fdb", l2, k.mac), ("vtep", nh))
                vteps.add(nh)
                if ipv4 and (l2, ipv4) not in local_ips:
                    add(("neigh", l2, ipv4), ("mac", k.mac))
            if ipv4 and len(a.vnis) > 1 and a.vnis[1] in cfg.l3vni_to_vrf:
                vrf = cfg.l3vni_to_vrf[a.vnis[1]]
                if (vrf, f"{ipv4}/32") not in local_routes:
                    add(("route", vrf, f"{ipv4}/32"), ("vxlan", nh, a.rmac, a.vnis[1]))
                    add(("rmac", a.vnis[1], nh), ("mac", a.rmac))
                    vteps.add(nh)

    if known_vteps is not None:
        known_vteps |= vteps
        vteps = known_vteps
    for vtep in vteps:
        nhs = state.ipv4.get(f"{vtep}/32")
        if nhs:
            add(("underlay", vtep), ("ecmp", nhs))
    return {k: frozenset(v) for k, v in exp.items()}
