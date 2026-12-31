"""Observed forwarding state of a SONiC leaf, read from ASIC_DB (Redis DB 1).

syncd runs in synchronous mode (`syncd -s`), so ASIC_STATE reflects objects that
SAI accepted. In full mode, keyspace notifications trigger a full re-read of the
relevant object types; in incremental mode they name the objects to re-fetch.
Neither read is atomic; transient inconsistencies are absorbed by the engine's
debounce.
"""
from __future__ import annotations

import json
from typing import Dict, Iterable, List, Optional, Set

import redis

from .control import LocalConfig

TYPES = ("ROUTE_ENTRY", "NEXT_HOP", "NEXT_HOP_GROUP_MEMBER", "FDB_ENTRY", "VLAN", "VLAN_MEMBER",
         "BRIDGE_PORT", "TUNNEL", "TUNNEL_MAP_ENTRY")
EVENT_PATTERNS = tuple(f"__keyspace@1__:ASIC_STATE:SAI_OBJECT_TYPE_{t}*" for t in
                       ("ROUTE_ENTRY", "NEXT_HOP", "FDB_ENTRY", "VLAN_MEMBER", "BRIDGE_PORT", "TUNNEL"))


class AsicObserver:
    """full: every read scans and fetches all objects. incremental: cache them and
    re-fetch only the objects named by keyspace notifications."""

    def __init__(self, host: str, port: int = 6379, incremental: bool = False) -> None:
        self.db = redis.Redis(host=host, port=port, db=1, decode_responses=True, socket_timeout=5)
        self.incremental = incremental
        self.cache: Optional[Dict[str, Dict[str, Dict[str, str]]]] = None
        self.need_resync = True
        self.dirty: Set[str] = set()
        self.overflows = 0
        self.resyncs = 0
        self._subscribe()

    def _subscribe(self) -> None:
        self.pubsub = self.db.pubsub(ignore_subscribe_messages=True)
        patterns = tuple(f"__keyspace@1__:ASIC_STATE:SAI_OBJECT_TYPE_{t}:*" for t in TYPES) \
            if self.incremental else EVENT_PATTERNS
        self.pubsub.psubscribe(*patterns)

    def reconnect(self) -> None:
        """Redis drops slow subscribers; subscribe again and read everything."""
        self.overflows += 1
        self.pubsub.close()
        self._subscribe()
        self.need_resync = True

    def fileno(self) -> int:
        return self.pubsub.connection._sock.fileno()

    def drain(self) -> int:
        """Consume pending notifications. Returns the number of changed objects
        (every notification in full mode)."""
        n = 0
        while (msg := self.pubsub.get_message(timeout=0.0)) is not None:
            if self.incremental:
                self.dirty.add(msg["channel"].split("__:", 1)[1])
            else:
                n += 1
        return self.refresh() if self.incremental else n

    def refresh(self) -> int:
        if not self.dirty or self.cache is None or self.need_resync:
            return 0
        keys, self.dirty = sorted(self.dirty), set()
        pipe = self.db.pipeline(transaction=False)
        for k in keys:
            pipe.hgetall(k)
        changed = 0
        for k, attrs in zip(keys, pipe.execute()):
            _, otype, ident = k.split(":", 2)
            table = self.cache.get(otype.replace("SAI_OBJECT_TYPE_", ""))
            if table is None or table.get(ident) == (attrs or None):
                continue
            changed += 1
            if attrs:
                table[ident] = attrs
            else:
                table.pop(ident, None)
        return changed

    def resync(self) -> None:
        while self.pubsub.get_message(timeout=0.0) is not None:
            pass
        self.dirty.clear()
        self.cache = self.snapshot()  # changes during the scan stay queued and are applied next
        self.need_resync = False
        self.resyncs += 1

    def close(self) -> None:
        self.pubsub.close()
        self.db.close()

    def snapshot(self) -> Dict[str, Dict[str, Dict[str, str]]]:
        keys: List[str] = []
        for t in TYPES:
            keys.extend(self.db.scan_iter(match=f"ASIC_STATE:SAI_OBJECT_TYPE_{t}:*", count=1000))
        pipe = self.db.pipeline(transaction=False)
        for k in keys:
            pipe.hgetall(k)
        out: Dict[str, Dict[str, Dict[str, str]]] = {t: {} for t in TYPES}
        for k, attrs in zip(keys, pipe.execute()):
            _, otype, ident = k.split(":", 2)
            if attrs:
                out[otype.replace("SAI_OBJECT_TYPE_", "")][ident] = attrs
        return out

    def read(self, cfg: LocalConfig, vteps: Set[str], expected_keys: Iterable[tuple]) -> Dict[tuple, tuple]:
        if not self.incremental:
            return map_asic(self.snapshot(), cfg, vteps, set(expected_keys))
        if self.cache is None or self.need_resync:
            self.resync()
        else:
            self.refresh()
        return map_asic(self.cache, cfg, vteps, set(expected_keys))


def map_asic(snap: Dict, cfg: LocalConfig, vteps: Set[str], expected_keys: Set[tuple]) -> Dict[tuple, tuple]:
    """Translate SAI objects into the daemon's forwarding key space."""
    vr_vni: Dict[str, int] = {}
    vlan_vni: Dict[int, int] = {}
    for a in snap["TUNNEL_MAP_ENTRY"].values():
        kind = a.get("SAI_TUNNEL_MAP_ENTRY_ATTR_TUNNEL_MAP_TYPE", "")
        if kind.endswith("VNI_TO_VIRTUAL_ROUTER_ID"):
            vr_vni[a["SAI_TUNNEL_MAP_ENTRY_ATTR_VIRTUAL_ROUTER_ID_VALUE"]] = int(
                a["SAI_TUNNEL_MAP_ENTRY_ATTR_VNI_ID_KEY"])
        elif kind.endswith("VNI_TO_VLAN_ID"):
            vlan_vni[int(a["SAI_TUNNEL_MAP_ENTRY_ATTR_VLAN_ID_VALUE"])] = int(
                a["SAI_TUNNEL_MAP_ENTRY_ATTR_VNI_ID_KEY"])
    vlan_of_oid = {oid: int(a.get("SAI_VLAN_ATTR_VLAN_ID", 0)) for oid, a in snap["VLAN"].items()}

    members: Dict[str, List[str]] = {}
    for a in snap["NEXT_HOP_GROUP_MEMBER"].values():
        grp = a.get("SAI_NEXT_HOP_GROUP_MEMBER_ATTR_NEXT_HOP_GROUP_ID")
        members.setdefault(grp, []).append(a.get("SAI_NEXT_HOP_GROUP_MEMBER_ATTR_NEXT_HOP_ID"))
    nexthop = snap["NEXT_HOP"]
    obs: Dict[tuple, tuple] = {}

    for ident, attrs in snap["ROUTE_ENTRY"].items():
        meta = json.loads(ident)
        dest, vr = meta.get("dest", ""), meta.get("vr", "")
        if ":" in dest:
            continue
        action = attrs.get("SAI_ROUTE_ENTRY_ATTR_PACKET_ACTION", "SAI_PACKET_ACTION_FORWARD")
        nh_oid = attrs.get("SAI_ROUTE_ENTRY_ATTR_NEXT_HOP_ID", "")
        hops = [nexthop.get(m, {}) for m in members.get(nh_oid, [])] if nh_oid in members else (
            [nexthop[nh_oid]] if nh_oid in nexthop else [])
        tunnel = [h for h in hops if h.get("SAI_NEXT_HOP_ATTR_TYPE") == "SAI_NEXT_HOP_TYPE_TUNNEL_ENCAP"]
        vni = vr_vni.get(vr)
        if vni in cfg.l3vni_to_vrf:
            key = ("route", cfg.l3vni_to_vrf[vni], dest)
            if action == "SAI_PACKET_ACTION_DROP":
                if key in expected_keys:
                    obs[key] = ("drop",)
                continue
            if len(hops) == 1 and tunnel:
                h = hops[0]
                obs[key] = ("vxlan", h.get("SAI_NEXT_HOP_ATTR_IP"),
                            h.get("SAI_NEXT_HOP_ATTR_TUNNEL_MAC", "").lower() or None,
                            int(h.get("SAI_NEXT_HOP_ATTR_TUNNEL_VNI", 0) or 0))
            elif tunnel or key in expected_keys:
                obs[key] = ("other", ";".join(sorted(h.get("SAI_NEXT_HOP_ATTR_IP", "?") for h in hops)))
        elif vr not in vr_vni and dest.endswith("/32") and dest[:-3] in vteps:
            key = ("underlay", dest[:-3])
            if action == "SAI_PACKET_ACTION_DROP" or not hops:
                obs[key] = ("drop",)
            else:
                obs[key] = ("ecmp", tuple(sorted(h.get("SAI_NEXT_HOP_ATTR_IP", "?") for h in hops)))

    for ident, attrs in snap["FDB_ENTRY"].items():
        endpoint = attrs.get("SAI_FDB_ENTRY_ATTR_ENDPOINT_IP")
        meta = json.loads(ident)
        vni = vlan_vni.get(vlan_of_oid.get(meta.get("bvid"), -1))
        if vni not in cfg.l2vnis:
            continue
        key = ("fdb", vni, meta.get("mac", "").lower())
        if attrs.get("SAI_FDB_ENTRY_ATTR_PACKET_ACTION") == "SAI_PACKET_ACTION_DROP":
            obs[key] = ("drop",)
        elif endpoint and endpoint != "0.0.0.0":
            obs[key] = ("vtep", endpoint)
        elif key in expected_keys:
            obs[key] = ("local", attrs.get("SAI_FDB_ENTRY_ATTR_BRIDGE_PORT_ID", "?"))

    tunnels, bports = snap["TUNNEL"], snap["BRIDGE_PORT"]
    for attrs in snap["VLAN_MEMBER"].values():
        bp = bports.get(attrs.get("SAI_VLAN_MEMBER_ATTR_BRIDGE_PORT_ID"), {})
        if bp.get("SAI_BRIDGE_PORT_ATTR_TYPE") != "SAI_BRIDGE_PORT_TYPE_TUNNEL":
            continue
        dst = tunnels.get(bp.get("SAI_BRIDGE_PORT_ATTR_TUNNEL_ID"), {}).get("SAI_TUNNEL_ATTR_ENCAP_DST_IP")
        vni = vlan_vni.get(vlan_of_oid.get(attrs.get("SAI_VLAN_MEMBER_ATTR_VLAN_ID"), -1))
        if dst and vni in cfg.l2vnis:
            obs[("flood", vni, dst)] = ("present",)
    return obs
