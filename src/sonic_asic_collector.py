"""SONiC ASIC_DB 4-Prefix Collector, Single-Key 4-Hop Atomic Lua Resolver,
and 5-Second Incremental Merkle-Hash Reconciler.

Protects SONiC's single-threaded redis-server by:
  1. Subscribing strictly to four ASIC_DB (DB 1) keyspace prefixes:
       - __keyspace@1__:ASIC_STATE:SAI_OBJECT_TYPE_ROUTE_ENTRY:*
       - __keyspace@1__:ASIC_STATE:SAI_OBJECT_TYPE_FDB_ENTRY:*
       - __keyspace@1__:ASIC_STATE:SAI_OBJECT_TYPE_NEXT_HOP_GROUP:*
       - __keyspace@1__:ASIC_STATE:SAI_OBJECT_TYPE_TUNNEL:*
     Explicitly EXCLUDING COUNTERS_DB and wildcard KEA subscriptions.
  2. Resolving every mutated key atomically via Algorithm 1 (sonic_lua_resolver.lua)
     loaded with SCRIPT LOAD and executed via EVALSHA (<= 8 HGETALL, < 20 us).
  3. Providing a non-atomic multi-RTT reader strictly for F6 torn-OID evaluation.
  4. Running a 5-second incremental per-VRF SHA-256 Merkle-hash reconciler
     (< 20 KB/s/switch) to heal any dropped Redis Pub/Sub notifications.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from .models import CanonicalTuple, MonotonicEvent, monotonic_ns, normalize_ip, normalize_mac


ASIC_DB_INDEX = 1

ALLOWED_ASIC_PREFIXES: Tuple[str, ...] = (
    "__keyspace@1__:ASIC_STATE:SAI_OBJECT_TYPE_ROUTE_ENTRY:*",
    "__keyspace@1__:ASIC_STATE:SAI_OBJECT_TYPE_FDB_ENTRY:*",
    "__keyspace@1__:ASIC_STATE:SAI_OBJECT_TYPE_NEXT_HOP_GROUP:*",
    "__keyspace@1__:ASIC_STATE:SAI_OBJECT_TYPE_TUNNEL:*",
)

FORBIDDEN_SUBSCRIPTIONS: Tuple[str, ...] = (
    "COUNTERS_DB",
    "__keyspace@2__",
    "__keyspace@*__:*",
)

DEFAULT_LUA_PATH = pathlib.Path(__file__).with_name("sonic_lua_resolver.lua")


@dataclass(frozen=True)
class LuaResolutionResult:
    """Result of a single-key 4-hop atomic Lua SAI OID resolution."""

    key: str
    canonical: Optional[CanonicalTuple]
    ops_count: int
    latency_us: float
    entry_kind: str
    truncated: bool
    timestamp_ns: int
    server_latency_us: float = 0.0


def _flat_to_dict(flat: Sequence[Any]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for i in range(0, len(flat) - 1, 2):
        k = flat[i].decode("utf-8") if isinstance(flat[i], bytes) else str(flat[i])
        v = flat[i + 1].decode("utf-8") if isinstance(flat[i + 1], bytes) else str(flat[i + 1])
        out[k] = v
    return out


def _decode_str(val: Any) -> str:
    return val.decode("utf-8") if isinstance(val, bytes) else str(val)


def parse_asic_key_json(redis_key: str) -> Tuple[str, Dict[str, Any]]:
    """Extract SAI object type and JSON key body from an ASIC_STATE key."""
    # Example: ASIC_STATE:SAI_OBJECT_TYPE_ROUTE_ENTRY:{"dest":"10.10.1.0/24","switch_id":"oid:0x21000000000000","vr":"oid:0x3000000000002"}
    parts = redis_key.split(":", 2)
    if len(parts) < 3:
        return ("", {})
    obj_type = parts[1]
    body = parts[2]
    if body.startswith("{"):
        try:
            return (obj_type, json.loads(body))
        except json.JSONDecodeError:
            return (obj_type, {})
    return (obj_type, {"oid": body})


def canonicalize_sai_chain(
    redis_key: str,
    entry_kind: str,
    entry_attrs: Mapping[str, str],
    nh_entries: Sequence[Tuple[str, Mapping[str, str]]],
    tunnel_entries: Mapping[str, Mapping[str, str]],
    vr_oid_to_vrf: Mapping[str, str],
    rif_oid_to_ifname: Mapping[str, str],
    vni_map: Mapping[str, int],
) -> Optional[CanonicalTuple]:
    """Convert dereferenced SAI 4-hop attributes into an OID-invariant CanonicalTuple."""
    if entry_kind == "MISSING" or not entry_attrs:
        return None

    _, key_meta = parse_asic_key_json(redis_key)

    if entry_kind == "FDB_ENTRY":
        mac = normalize_mac(key_meta.get("mac"))
        if not mac:
            return None
        bvid = str(key_meta.get("bvid", ""))
        vni = vni_map.get(bvid, 0)
        vrf = vr_oid_to_vrf.get(bvid, "default")
        endpoint_ip = normalize_ip(entry_attrs.get("SAI_FDB_ENTRY_ATTR_ENDPOINT_IP"))
        if not endpoint_ip:
            for _, tun_attrs in tunnel_entries.values():
                vni = vni or int(tun_attrs.get("SAI_TUNNEL_ATTR_VXLAN_VNI", 0) or 0)
        action = entry_attrs.get("SAI_FDB_ENTRY_ATTR_PACKET_ACTION", "SAI_PACKET_ACTION_FORWARD")
        if action == "SAI_PACKET_ACTION_DROP":
            return None
        nhs = [(endpoint_ip, f"vxlan{vni}")] if endpoint_ip else []
        return CanonicalTuple.create(
            vrf=vrf,
            vni=vni,
            key=mac,
            nh_multiset=nhs,
            encap_vtep=endpoint_ip,
            rmac=mac if endpoint_ip else None,
            pending_neigh=False,
        )

    # ROUTE_ENTRY
    action = entry_attrs.get("SAI_ROUTE_ENTRY_ATTR_PACKET_ACTION", "SAI_PACKET_ACTION_FORWARD")
    if action == "SAI_PACKET_ACTION_DROP":
        return None

    dest = str(key_meta.get("dest", "")).lower()
    if not dest:
        return None
    vr_oid = str(key_meta.get("vr", ""))
    vrf = vr_oid_to_vrf.get(vr_oid, vr_oid or "default")

    nhs: List[Tuple[str, str]] = []
    encap_vtep: Optional[str] = None
    rmac: Optional[str] = None
    vni = vni_map.get(vr_oid, 0)

    for _oid, nh_attrs in nh_entries:
        nh_type = nh_attrs.get("SAI_NEXT_HOP_ATTR_TYPE", "")
        nh_ip = normalize_ip(nh_attrs.get("SAI_NEXT_HOP_ATTR_IP"))
        rif_oid = nh_attrs.get("SAI_NEXT_HOP_ATTR_ROUTER_INTERFACE_ID", "")
        egress_if = rif_oid_to_ifname.get(rif_oid, "")
        tun_oid = nh_attrs.get("SAI_NEXT_HOP_ATTR_TUNNEL_ID", "")
        tun_mac = normalize_mac(nh_attrs.get("SAI_NEXT_HOP_ATTR_TUNNEL_MAC"))
        tun_vni = int(nh_attrs.get("SAI_NEXT_HOP_ATTR_TUNNEL_VNI", 0) or 0)

        if tun_vni:
            vni = tun_vni
        if tun_mac:
            rmac = tun_mac

        if nh_type == "SAI_NEXT_HOP_TYPE_TUNNEL_ENCAP" or tun_oid:
            if nh_ip:
                encap_vtep = nh_ip
            if tun_oid and tun_oid in tunnel_entries:
                tun_attrs = tunnel_entries[tun_oid]
                if not vni and "SAI_TUNNEL_ATTR_VXLAN_VNI" in tun_attrs:
                    vni = int(tun_attrs["SAI_TUNNEL_ATTR_VXLAN_VNI"])
                if not encap_vtep and "SAI_TUNNEL_ATTR_ENCAP_DST_IP" in tun_attrs:
                    encap_vtep = normalize_ip(tun_attrs["SAI_TUNNEL_ATTR_ENCAP_DST_IP"])
            if nh_ip:
                nhs.append((nh_ip, egress_if or (f"vxlan{vni}" if vni else "vxlan")))
        elif nh_ip:
            nhs.append((nh_ip, egress_if))

    return CanonicalTuple.create(
        vrf=vrf,
        vni=vni,
        key=dest,
        nh_multiset=nhs,
        encap_vtep=encap_vtep,
        rmac=rmac,
        pending_neigh=False,
    )


class SonicAsicCollector:
    """SONiC ASIC_DB 4-prefix subscriber + atomic Lua SAI OID resolver."""

    def __init__(
        self,
        redis_client: Any,
        lua_path: pathlib.Path = DEFAULT_LUA_PATH,
        switch_id: str = "sonic-leaf",
        max_hgetall_ops: int = 8,
    ) -> None:
        self.redis = redis_client
        self.lua_source = lua_path.read_text(encoding="utf-8")
        self.switch_id = switch_id
        self.max_hgetall_ops = min(8, max(1, int(max_hgetall_ops)))
        self._lua_sha: Optional[str] = None

        # Scoped local OID indexes (updated from events, zero Redis KEYS/SCAN)
        self.vr_oid_to_vrf: Dict[str, str] = {}
        self.rif_oid_to_ifname: Dict[str, str] = {}
        self.vni_map: Dict[str, int] = {}
        self.nhg_members: Dict[str, List[str]] = {}  # nhg_oid -> [nh_oid, ...]

        # Telemetry metrics
        self.atomic_latencies_us: List[float] = []
        self.max_observed_ops: int = 0
        self.canonical_state: Dict[str, CanonicalTuple] = {}

    def load_script(self) -> str:
        """Preload sonic_lua_resolver.lua into Redis via SCRIPT LOAD."""
        sha = self.redis.script_load(self.lua_source)
        self._lua_sha = _decode_str(sha)
        return self._lua_sha

    def register_nhg_members(self, nhg_oid: str, member_nh_oids: Sequence[str]) -> None:
        """Register exact NEXT_HOP OIDs belonging to a NEXT_HOP_GROUP (zero-scan index)."""
        self.nhg_members[nhg_oid] = list(member_nh_oids)

    def bootstrap_oid_maps(self, config_db_client: Optional[Any] = None) -> Dict[str, int]:
        """One-time startup bootstrap of VR->VRF, VLAN->VNI, RIF, and NHG member OID caches.

        Called strictly once at daemon startup; runtime per-key Lua EVALSHA calls
        perform ZERO KEYS/SCAN operations and touch strictly <= 8 HGETALL keys.
        """
        vni_to_vrf: Dict[int, str] = {}
        vlan_id_to_vrf: Dict[int, str] = {}
        vlan_id_to_vni: Dict[int, int] = {}

        if config_db_client is not None:
            for k in config_db_client.scan_iter(match="VRF|*", count=100):
                ks = _decode_str(k)
                vrf_name = ks.split("|", 1)[1]
                attrs = {_decode_str(ak): _decode_str(av) for ak, av in config_db_client.hgetall(k).items()}
                if "vni" in attrs and attrs["vni"].isdigit():
                    vni_to_vrf[int(attrs["vni"])] = vrf_name
            for k in config_db_client.scan_iter(match="VLAN_INTERFACE|*", count=200):
                ks = _decode_str(k)
                parts = ks.split("|")
                if len(parts) == 2 and parts[1].startswith("Vlan"):
                    vid_str = parts[1][4:]
                    if vid_str.isdigit():
                        attrs = {_decode_str(ak): _decode_str(av) for ak, av in config_db_client.hgetall(k).items()}
                        if "vrf_name" in attrs:
                            vlan_id_to_vrf[int(vid_str)] = attrs["vrf_name"]
            for k in config_db_client.scan_iter(match="VXLAN_TUNNEL_MAP|*", count=200):
                attrs = {_decode_str(ak): _decode_str(av) for ak, av in config_db_client.hgetall(k).items()}
                vstr = attrs.get("vlan", "")
                if vstr.startswith("Vlan") and vstr[4:].isdigit() and attrs.get("vni", "").isdigit():
                    vlan_id_to_vni[int(vstr[4:])] = int(attrs["vni"])

        # Map TUNNEL_MAP_ENTRY -> VR OID <-> L3VNI & VLAN ID <-> L2VNI
        for k in self.redis.scan_iter(match="ASIC_STATE:SAI_OBJECT_TYPE_TUNNEL_MAP_ENTRY:*", count=200):
            attrs = {_decode_str(ak): _decode_str(av) for ak, av in self.redis.hgetall(k).items()}
            mtype = attrs.get("SAI_TUNNEL_MAP_ENTRY_ATTR_TUNNEL_MAP_TYPE", "")
            if mtype == "SAI_TUNNEL_MAP_TYPE_VNI_TO_VIRTUAL_ROUTER_ID":
                vni = int(attrs.get("SAI_TUNNEL_MAP_ENTRY_ATTR_VNI_ID_KEY", "0") or 0)
                vr_oid = attrs.get("SAI_TUNNEL_MAP_ENTRY_ATTR_VIRTUAL_ROUTER_ID_VALUE", "")
                if vr_oid and vni:
                    self.vni_map[vr_oid] = vni
                    self.vr_oid_to_vrf[vr_oid] = vni_to_vrf.get(vni, f"Vrf_VNI{vni}")
            elif mtype == "SAI_TUNNEL_MAP_TYPE_VIRTUAL_ROUTER_ID_TO_VNI":
                vni = int(attrs.get("SAI_TUNNEL_MAP_ENTRY_ATTR_VNI_ID_VALUE", "0") or 0)
                vr_oid = attrs.get("SAI_TUNNEL_MAP_ENTRY_ATTR_VIRTUAL_ROUTER_ID_KEY", "")
                if vr_oid and vni:
                    self.vni_map[vr_oid] = vni
                    self.vr_oid_to_vrf[vr_oid] = vni_to_vrf.get(vni, f"Vrf_VNI{vni}")
            elif mtype == "SAI_TUNNEL_MAP_TYPE_VNI_TO_VLAN_ID":
                vni = int(attrs.get("SAI_TUNNEL_MAP_ENTRY_ATTR_VNI_ID_KEY", "0") or 0)
                vid = int(attrs.get("SAI_TUNNEL_MAP_ENTRY_ATTR_VLAN_ID_VALUE", "0") or 0)
                if vid and vni:
                    vlan_id_to_vni[vid] = vni

        # Default VR OID (any VIRTUAL_ROUTER not in tenant map) -> "default"
        for k in self.redis.scan_iter(match="ASIC_STATE:SAI_OBJECT_TYPE_VIRTUAL_ROUTER:*", count=100):
            vr_oid = _decode_str(k).split("SAI_OBJECT_TYPE_VIRTUAL_ROUTER:", 1)[1]
            if vr_oid not in self.vr_oid_to_vrf:
                self.vr_oid_to_vrf[vr_oid] = "default"

        # Map VLAN OID (bvid) -> (VRF, L2VNI)
        for k in self.redis.scan_iter(match="ASIC_STATE:SAI_OBJECT_TYPE_VLAN:*", count=100):
            bvid = _decode_str(k).split("SAI_OBJECT_TYPE_VLAN:", 1)[1]
            attrs = {_decode_str(ak): _decode_str(av) for ak, av in self.redis.hgetall(k).items()}
            vid_str = attrs.get("SAI_VLAN_ATTR_VLAN_ID", "")
            if vid_str.isdigit():
                vid = int(vid_str)
                if vid in vlan_id_to_vni:
                    self.vni_map[bvid] = vlan_id_to_vni[vid]
                if vid in vlan_id_to_vrf:
                    self.vr_oid_to_vrf[bvid] = vlan_id_to_vrf[vid]

        # Map NEXT_HOP_GROUP -> member NEXT_HOP OIDs
        self.nhg_members.clear()
        for k in self.redis.scan_iter(match="ASIC_STATE:SAI_OBJECT_TYPE_NEXT_HOP_GROUP_MEMBER:*", count=200):
            attrs = {_decode_str(ak): _decode_str(av) for ak, av in self.redis.hgetall(k).items()}
            nhg_oid = attrs.get("SAI_NEXT_HOP_GROUP_MEMBER_ATTR_NEXT_HOP_GROUP_ID", "")
            nh_oid = attrs.get("SAI_NEXT_HOP_GROUP_MEMBER_ATTR_NEXT_HOP_ID", "")
            if nhg_oid and nh_oid:
                self.nhg_members.setdefault(nhg_oid, []).append(nh_oid)

        # Map ROUTER_INTERFACE OID -> label
        for k in self.redis.scan_iter(match="ASIC_STATE:SAI_OBJECT_TYPE_ROUTER_INTERFACE:*", count=100):
            rif_oid = _decode_str(k).split("SAI_OBJECT_TYPE_ROUTER_INTERFACE:", 1)[1]
            attrs = {_decode_str(ak): _decode_str(av) for ak, av in self.redis.hgetall(k).items()}
            rtype = attrs.get("SAI_ROUTER_INTERFACE_ATTR_TYPE", "")
            if "VLAN" in rtype:
                bvid = attrs.get("SAI_ROUTER_INTERFACE_ATTR_VLAN_ID", "")
                self.rif_oid_to_ifname[rif_oid] = self.vr_oid_to_vrf.get(bvid, rif_oid)
            else:
                port_oid = attrs.get("SAI_ROUTER_INTERFACE_ATTR_PORT_ID", rif_oid)
                self.rif_oid_to_ifname[rif_oid] = port_oid

        return {
            "vr_mappings": len(self.vr_oid_to_vrf),
            "vni_mappings": len(self.vni_map),
            "nhg_groups": len(self.nhg_members),
            "rif_mappings": len(self.rif_oid_to_ifname),
        }

    def subscribe_channels(self) -> Tuple[str, ...]:
        """Return the exact 4 allowed ASIC_DB keyspace channels (never COUNTERS_DB/KEA)."""
        return ALLOWED_ASIC_PREFIXES

    def create_pubsub(self) -> Any:
        """Create a Redis PubSub subscribed strictly to the 4 ASIC_DB SAI prefixes."""
        ps = self.redis.pubsub(ignore_subscribe_messages=True)
        ps.psubscribe(*ALLOWED_ASIC_PREFIXES)
        return ps

    def read_key_atomic(
        self,
        redis_key: str,
        nhg_member_keys: Optional[Sequence[str]] = None,
    ) -> LuaResolutionResult:
        """Execute Algorithm 1 atomically via EVALSHA in <= 8 HGETALL ops."""
        if self._lua_sha is None:
            self.load_script()

        keys: List[str] = [redis_key]
        if nhg_member_keys:
            keys.extend(nhg_member_keys)

        t0 = time.perf_counter_ns()
        ts_ns = monotonic_ns()
        raw = self.redis.evalsha(self._lua_sha, len(keys), *keys, str(self.max_hgetall_ops))
        latency_us = (time.perf_counter_ns() - t0) / 1000.0

        ops_count = int(raw[0])
        entry_kind = _decode_str(raw[1])
        entry_attrs = _flat_to_dict(raw[2])
        nh_list_raw = raw[4]
        tun_list_raw = raw[5]
        truncated = bool(int(raw[6]))
        server_us = float(int(raw[7])) if len(raw) > 7 else 0.0

        nh_entries: List[Tuple[str, Dict[str, str]]] = []
        for item in nh_list_raw:
            nh_entries.append((_decode_str(item[0]), _flat_to_dict(item[1])))

        tun_entries: Dict[str, Dict[str, str]] = {}
        for item in tun_list_raw:
            tun_entries[_decode_str(item[0])] = _flat_to_dict(item[1])

        canonical = canonicalize_sai_chain(
            redis_key=redis_key,
            entry_kind=entry_kind,
            entry_attrs=entry_attrs,
            nh_entries=nh_entries,
            tunnel_entries=tun_entries,
            vr_oid_to_vrf=self.vr_oid_to_vrf,
            rif_oid_to_ifname=self.rif_oid_to_ifname,
            vni_map=self.vni_map,
        )

        self.atomic_latencies_us.append(latency_us)
        if ops_count > self.max_observed_ops:
            self.max_observed_ops = ops_count

        if canonical is not None:
            self.canonical_state[redis_key] = canonical
        else:
            self.canonical_state.pop(redis_key, None)

        return LuaResolutionResult(
            key=redis_key,
            canonical=canonical,
            ops_count=ops_count,
            latency_us=latency_us,
            entry_kind=entry_kind,
            truncated=truncated,
            timestamp_ns=ts_ns,
            server_latency_us=server_us,
        )

    def read_key_nonatomic(
        self,
        redis_key: str,
        nhg_member_keys: Optional[Sequence[str]] = None,
        inter_hop_delay_sec: float = 0.0,
    ) -> Tuple[Optional[CanonicalTuple], float]:
        """Non-atomic sequential multi-RTT Python reader (strictly for F6 torn-OID baseline)."""
        t0 = time.perf_counter_ns()
        raw_entry = self.redis.hgetall(redis_key)
        entry_attrs = {
            _decode_str(k): _decode_str(v) for k, v in (raw_entry or {}).items()
        }
        if not entry_attrs:
            return None, (time.perf_counter_ns() - t0) / 1000.0

        if inter_hop_delay_sec > 0:
            time.sleep(inter_hop_delay_sec)

        entry_kind = "FDB_ENTRY" if "SAI_OBJECT_TYPE_FDB_ENTRY" in redis_key else "ROUTE_ENTRY"
        nh_entries: List[Tuple[str, Dict[str, str]]] = []
        tun_entries: Dict[str, Dict[str, str]] = {}

        if entry_kind == "ROUTE_ENTRY":
            nh_oid = entry_attrs.get("SAI_ROUTE_ENTRY_ATTR_NEXT_HOP_ID", "")
            candidate_oids: List[str] = []
            if nhg_member_keys:
                for mk in nhg_member_keys:
                    if "SAI_OBJECT_TYPE_NEXT_HOP_GROUP_MEMBER:" in mk:
                        mraw = self.redis.hgetall(mk)
                        md = {_decode_str(k): _decode_str(v) for k, v in (mraw or {}).items()}
                        if md.get("SAI_NEXT_HOP_GROUP_MEMBER_ATTR_NEXT_HOP_ID"):
                            candidate_oids.append(md["SAI_NEXT_HOP_GROUP_MEMBER_ATTR_NEXT_HOP_ID"])
                    elif "SAI_OBJECT_TYPE_NEXT_HOP:" in mk:
                        candidate_oids.append(mk.rsplit(":", 1)[-1])
                    else:
                        candidate_oids.append(mk)
            elif nh_oid:
                nhg_raw = self.redis.hgetall(f"ASIC_STATE:SAI_OBJECT_TYPE_NEXT_HOP_GROUP:{nh_oid}")
                if nhg_raw:
                    nhgd = {_decode_str(k): _decode_str(v) for k, v in nhg_raw.items()}
                    raw_list = nhgd.get("SAI_NEXT_HOP_GROUP_ATTR_NEXT_HOP_LIST", "")
                    for tok in raw_list.replace(":oid:", ",oid:").split(","):
                        if tok.startswith("oid:0x"):
                            candidate_oids.append(tok)
                else:
                    candidate_oids.append(nh_oid)

            for cid in candidate_oids:
                if inter_hop_delay_sec > 0:
                    time.sleep(inter_hop_delay_sec)
                nh_raw = self.redis.hgetall(f"ASIC_STATE:SAI_OBJECT_TYPE_NEXT_HOP:{cid}")
                if nh_raw:
                    nhd = {_decode_str(k): _decode_str(v) for k, v in nh_raw.items()}
                    nh_entries.append((cid, nhd))
                    tun_oid = nhd.get("SAI_NEXT_HOP_ATTR_TUNNEL_ID", "")
                    if tun_oid and tun_oid not in tun_entries:
                        tun_raw = self.redis.hgetall(f"ASIC_STATE:SAI_OBJECT_TYPE_TUNNEL:{tun_oid}")
                        if tun_raw:
                            tun_entries[tun_oid] = {
                                _decode_str(k): _decode_str(v) for k, v in tun_raw.items()
                            }

        canonical = canonicalize_sai_chain(
            redis_key=redis_key,
            entry_kind=entry_kind,
            entry_attrs=entry_attrs,
            nh_entries=nh_entries,
            tunnel_entries=tun_entries,
            vr_oid_to_vrf=self.vr_oid_to_vrf,
            rif_oid_to_ifname=self.rif_oid_to_ifname,
            vni_map=self.vni_map,
        )
        latency_us = (time.perf_counter_ns() - t0) / 1000.0
        return canonical, latency_us


# =============================================================================
# 5-Second Incremental Per-VRF SHA-256 Merkle-Hash Reconciler
# =============================================================================


@dataclass(frozen=True)
class MerkleDiffReport:
    """Result of reconciling two per-VRF Merkle trees."""

    vrf: str
    root_matched: bool
    mismatched_keys: Tuple[str, ...]
    wire_bytes: int
    interval_sec: float

    @property
    def bytes_per_sec(self) -> float:
        return self.wire_bytes / max(0.001, self.interval_sec)


class MerkleTree:
    """Deterministic content-hashed binary SHA-256 Merkle tree over canonical tuples.

    Maps every key k deterministically to bucket `sha256(k) % num_buckets` (power-of-2
    fixed-radix partition). Unlike positional slicing, inserting or deleting a key
    modifies ONLY its single hash bucket and never shifts sibling buckets, enabling
    O(log B) top-down binary descent for additions, deletions, and mutations alike.
    """

    def __init__(
        self,
        vrf: str,
        entries: Mapping[str, CanonicalTuple],
        bucket_size: int = 16,
        num_buckets: int = 256,
    ) -> None:
        self.vrf = vrf
        self.bucket_size = max(1, int(bucket_size))
        # Ensure num_buckets is a power of 2 for balanced binary tree descent
        nb = max(16, int(num_buckets))
        self.num_buckets = 1 << (nb - 1).bit_length()
        self.sorted_keys: Tuple[str, ...] = tuple(sorted(entries.keys()))
        self.leaf_hashes: Dict[str, bytes] = {}
        bucket_lists: List[List[str]] = [[] for _ in range(self.num_buckets)]
        for k in self.sorted_keys:
            kh = hashlib.sha256(k.encode("utf-8")).digest()
            bidx = int.from_bytes(kh[:2], "big") % self.num_buckets
            bucket_lists[bidx].append(k)
            h = hashlib.sha256(k.encode("utf-8") + b"\x00" + entries[k].sha256_digest()).digest()
            self.leaf_hashes[k] = h

        self.buckets: List[Tuple[str, ...]] = [tuple(bl) for bl in bucket_lists]
        if not self.sorted_keys:
            self.levels: List[List[bytes]] = [[hashlib.sha256(b"EMPTY:" + vrf.encode("utf-8")).digest()]]
        else:
            lvl0: List[bytes] = []
            for bidx, bkeys in enumerate(self.buckets):
                hasher = hashlib.sha256()
                hasher.update(bidx.to_bytes(2, "big"))
                for k in bkeys:
                    hasher.update(self.leaf_hashes[k])
                lvl0.append(hasher.digest())
            self.levels = [lvl0]
            while len(self.levels[-1]) > 1:
                prev = self.levels[-1]
                nxt: List[bytes] = []
                for i in range(0, len(prev), 2):
                    left = prev[i]
                    right = prev[i + 1] if i + 1 < len(prev) else left
                    nxt.append(hashlib.sha256(left + right).digest())
                self.levels.append(nxt)

    @property
    def root_hash(self) -> bytes:
        return self.levels[-1][0]

    @property
    def root_hex(self) -> str:
        return self.root_hash.hex()

    def bucket_digest(self, idx: int) -> Optional[bytes]:
        if 0 <= idx < len(self.levels[0]):
            return self.levels[0][idx]
        return None


class MerkleTreeReconciler:
    """5-second per-VRF incremental Merkle reconciler (< 20 KB/s/switch)."""

    def __init__(self, interval_sec: float = 5.0, bucket_size: int = 16, num_buckets: int = 256) -> None:
        self.interval_sec = float(interval_sec)
        self.bucket_size = int(bucket_size)
        self.num_buckets = int(num_buckets)
        self.total_wire_bytes: int = 0
        self.total_reconciliations: int = 0

    def build_per_vrf_trees(
        self, tuples: Iterable[CanonicalTuple]
    ) -> Dict[str, MerkleTree]:
        grouped: Dict[str, Dict[str, CanonicalTuple]] = {}
        for t in tuples:
            grouped.setdefault(t.vrf, {})[t.key] = t
        return {
            vrf: MerkleTree(vrf, entries, bucket_size=self.bucket_size, num_buckets=self.num_buckets)
            for vrf, entries in grouped.items()
        }

    def reconcile_vrf(
        self,
        ctrl_tree: MerkleTree,
        dp_tree: MerkleTree,
    ) -> MerkleDiffReport:
        """Compare two MerkleTrees for a VRF via O(log B) top-down binary descent."""
        self.total_reconciliations += 1
        wire_bytes = 64 + len(ctrl_tree.vrf.encode("utf-8")) + 16

        if ctrl_tree.root_hash == dp_tree.root_hash:
            self.total_wire_bytes += wire_bytes
            return MerkleDiffReport(
                vrf=ctrl_tree.vrf,
                root_matched=True,
                mismatched_keys=(),
                wire_bytes=wire_bytes,
                interval_sec=self.interval_sec,
            )

        # Because both trees use the same deterministic content-hashed bucket layout,
        # top-down binary descent works in O(log B) even when keys are added or deleted!
        divergent_buckets: List[int] = []
        if len(ctrl_tree.levels) == len(dp_tree.levels) and len(ctrl_tree.levels) > 1:
            active_nodes = [0]
            top = len(ctrl_tree.levels) - 1
            for lvl in range(top - 1, -1, -1):
                next_active: List[int] = []
                for parent in active_nodes:
                    for child in (parent * 2, parent * 2 + 1):
                        if child < len(ctrl_tree.levels[lvl]):
                            wire_bytes += 64
                            if ctrl_tree.levels[lvl][child] != dp_tree.levels[lvl][child]:
                                next_active.append(child)
                active_nodes = next_active
            divergent_buckets = active_nodes
        else:
            # One side is completely empty: only non-empty buckets differ
            for idx in range(max(len(ctrl_tree.buckets), len(dp_tree.buckets))):
                if (idx < len(ctrl_tree.buckets) and ctrl_tree.buckets[idx]) or (
                    idx < len(dp_tree.buckets) and dp_tree.buckets[idx]
                ):
                    divergent_buckets.append(idx)

        candidate_keys = set()
        for bidx in divergent_buckets:
            if bidx < len(ctrl_tree.buckets):
                candidate_keys.update(ctrl_tree.buckets[bidx])
            if bidx < len(dp_tree.buckets):
                candidate_keys.update(dp_tree.buckets[bidx])

        mismatched: List[str] = []
        for k in sorted(candidate_keys):
            wire_bytes += len(k.encode("utf-8")) + 32
            if ctrl_tree.leaf_hashes.get(k) != dp_tree.leaf_hashes.get(k):
                mismatched.append(k)

        self.total_wire_bytes += wire_bytes
        return MerkleDiffReport(
            vrf=ctrl_tree.vrf,
            root_matched=False,
            mismatched_keys=tuple(mismatched),
            wire_bytes=wire_bytes,
            interval_sec=self.interval_sec,
        )

    def reconcile_all(
        self,
        ctrl_tuples: Iterable[CanonicalTuple],
        dp_tuples: Iterable[CanonicalTuple],
    ) -> Tuple[List[MerkleDiffReport], float]:
        """Reconcile all VRFs and return (reports, aggregate_bytes_per_sec)."""
        ctrl_trees = self.build_per_vrf_trees(ctrl_tuples)
        dp_trees = self.build_per_vrf_trees(dp_tuples)
        all_vrfs = sorted(set(ctrl_trees.keys()) | set(dp_trees.keys()))

        reports: List[MerkleDiffReport] = []
        total_bytes = 0
        for vrf in all_vrfs:
            ct = ctrl_trees.get(vrf, MerkleTree(vrf, {}, bucket_size=self.bucket_size))
            dt = dp_trees.get(vrf, MerkleTree(vrf, {}, bucket_size=self.bucket_size))
            rep = self.reconcile_vrf(ct, dt)
            reports.append(rep)
            total_bytes += rep.wire_bytes
        return reports, total_bytes / max(0.001, self.interval_sec)
