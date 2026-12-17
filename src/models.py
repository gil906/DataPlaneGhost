"""Core formal models for DataPlaneGhost (IEEE TNSM T23).

Implements Equation (1) CanonicalTuple, the 5 divergence fault classes,
the 5 ordered pipeline attribution layers, and CLOCK_MONOTONIC event records.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Mapping, Optional, Sequence, Tuple, Union


def monotonic_ns() -> int:
    """Return switch-local CLOCK_MONOTONIC timestamp in nanoseconds."""
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)


def normalize_mac(mac: Optional[str]) -> Optional[str]:
    """Normalize MAC addresses to lowercase colon-separated form (aa:bb:cc:dd:ee:ff)."""
    if mac is None:
        return None
    cleaned = mac.strip().lower().replace("-", ":")
    if not cleaned or cleaned in {"none", "null", "00:00:00:00:00:00"}:
        return None
    parts = cleaned.split(":")
    if len(parts) == 6:
        return ":".join(p.zfill(2) for p in parts)
    return cleaned


def normalize_ip(ip: Optional[str]) -> Optional[str]:
    """Normalize IP string or return None for empty/sentinel values."""
    if ip is None:
        return None
    cleaned = ip.strip().lower()
    if not cleaned or cleaned in {"none", "null", "0.0.0.0", "::"}:
        return None
    return cleaned


class DivergenceClass(str, Enum):
    """Five formal cross-layer divergence classes (Definition 2)."""

    MISSING_FIB_FDB = "MISSING_FIB_FDB"
    ORPHAN_STALE = "ORPHAN_STALE"
    PARTIAL_ECMP_NHG = "PARTIAL_ECMP_NHG"
    WRONG_VTEP_RMAC_ENCAP = "WRONG_VTEP_RMAC_ENCAP"
    VNI_VRF_LEAK = "VNI_VRF_LEAK"


class PipelineLayer(str, Enum):
    """Five ordered switch pipeline checkpoints for fault localization."""

    BGPD = "BGPD"
    ZEBRA_FPMSYNCD = "ZEBRA_FPMSYNCD"
    ORCHAGENT = "ORCHAGENT"
    SYNCD_SAI = "SYNCD_SAI"
    KERNEL_VXLAN_FDB = "KERNEL_VXLAN_FDB"

    @property
    def order(self) -> int:
        return _LAYER_ORDER[self]


_LAYER_ORDER = {
    PipelineLayer.BGPD: 0,
    PipelineLayer.ZEBRA_FPMSYNCD: 1,
    PipelineLayer.ORCHAGENT: 2,
    PipelineLayer.SYNCD_SAI: 3,
    PipelineLayer.KERNEL_VXLAN_FDB: 4,
}


NHInput = Union[str, Tuple[str, str], Sequence[str]]


def canonicalize_nh_multiset(
    nh_items: Iterable[NHInput],
) -> Tuple[Tuple[str, str], ...]:
    """Convert an arbitrary iterable of next-hops into a canonical sorted multiset tuple.

    Each element is normalized to (nexthop_ip, egress_if). Sorting yields an
    OID-invariant, order-independent, hashable multiset representation that
    preserves multiplicity (e.g., weighted/duplicate ECMP entries).
    """
    normalized: list[Tuple[str, str]] = []
    for item in nh_items:
        if isinstance(item, str):
            ip = item.strip().lower()
            egress_if = ""
        elif isinstance(item, (tuple, list)) and len(item) >= 2:
            ip = str(item[0]).strip().lower()
            egress_if = str(item[1]).strip()
        elif isinstance(item, (tuple, list)) and len(item) == 1:
            ip = str(item[0]).strip().lower()
            egress_if = ""
        else:
            raise TypeError(f"Unsupported next-hop element: {item!r}")
        if ip or egress_if:
            normalized.append((ip, egress_if))
    normalized.sort()
    return tuple(normalized)


@dataclass(frozen=True)
class CanonicalTuple:
    """OID-invariant canonical forwarding tuple (Equation 1).

    c(k) = (vrf, vni, key, M_nh, v_encap, rmac, beta_pend)
    """

    vrf: str
    vni: int
    key: str
    nh_multiset: Tuple[Tuple[str, str], ...] = ()
    encap_vtep: Optional[str] = None
    rmac: Optional[str] = None
    pending_neigh: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "vrf", str(self.vrf).strip() or "default")
        object.__setattr__(self, "vni", int(self.vni))
        object.__setattr__(self, "key", str(self.key).strip().lower())
        object.__setattr__(self, "nh_multiset", canonicalize_nh_multiset(self.nh_multiset))
        object.__setattr__(self, "encap_vtep", normalize_ip(self.encap_vtep))
        object.__setattr__(self, "rmac", normalize_mac(self.rmac))
        object.__setattr__(self, "pending_neigh", bool(self.pending_neigh))

    @classmethod
    def create(
        cls,
        vrf: str,
        vni: int,
        key: str,
        nh_multiset: Iterable[NHInput] = (),
        encap_vtep: Optional[str] = None,
        rmac: Optional[str] = None,
        pending_neigh: bool = False,
    ) -> "CanonicalTuple":
        """Convenience factory accepting lists/sets/strings for nh_multiset."""
        return cls(
            vrf=vrf,
            vni=vni,
            key=key,
            nh_multiset=canonicalize_nh_multiset(nh_multiset),
            encap_vtep=encap_vtep,
            rmac=rmac,
            pending_neigh=pending_neigh,
        )

    @property
    def overlay_key(self) -> Tuple[str, int, str]:
        """Return canonical 3-tuple key k = (vrf, vni, key)."""
        return (self.vrf, self.vni, self.key)

    @property
    def nh_frozenset(self) -> frozenset[Tuple[str, str]]:
        """Unique next-hop set view when multiplicity is not needed."""
        return frozenset(self.nh_multiset)

    def to_dict(self) -> dict[str, Any]:
        return {
            "vrf": self.vrf,
            "vni": self.vni,
            "key": self.key,
            "nh_multiset": [list(nh) for nh in self.nh_multiset],
            "encap_vtep": self.encap_vtep,
            "rmac": self.rmac,
            "pending_neigh": self.pending_neigh,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "CanonicalTuple":
        return cls.create(
            vrf=data["vrf"],
            vni=data["vni"],
            key=data["key"],
            nh_multiset=data.get("nh_multiset", ()),
            encap_vtep=data.get("encap_vtep"),
            rmac=data.get("rmac"),
            pending_neigh=data.get("pending_neigh", False),
        )

    def to_canonical_json(self) -> str:
        """Deterministic JSON representation for hashing and Merkle trees."""
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))

    def sha256_digest(self) -> bytes:
        """SHA-256 digest of the canonical serialization."""
        return hashlib.sha256(self.to_canonical_json().encode("utf-8")).digest()

    def sha256_hex(self) -> str:
        return self.sha256_digest().hex()


@dataclass(frozen=True)
class MonotonicEvent:
    """Switch-local event stamped with CLOCK_MONOTONIC nanoseconds."""

    source: str
    event_type: str
    key: str
    payload: dict[str, Any] = field(default_factory=dict)
    timestamp_ns: int = field(default_factory=monotonic_ns)
    switch_id: str = "local"

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp_ns": self.timestamp_ns,
            "switch_id": self.switch_id,
            "source": self.source,
            "event_type": self.event_type,
            "key": self.key,
            "payload": self.payload,
        }


@dataclass(frozen=True)
class CanonicalDiff:
    """Symmetric structural delta D(k, t) between Pi_ctrl and Phi_dp."""

    key: str
    ctrl: Optional[CanonicalTuple]
    dp: Optional[CanonicalTuple]
    changed_fields: Tuple[str, ...] = ()

    @property
    def is_empty(self) -> bool:
        return self.ctrl == self.dp

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "ctrl": self.ctrl.to_dict() if self.ctrl else None,
            "dp": self.dp.to_dict() if self.dp else None,
            "changed_fields": list(self.changed_fields),
        }


@dataclass(frozen=True)
class AlertRecord:
    """Structured output of Equation (6) Alert(k, t) evaluation."""

    is_alert: bool
    key: str
    divergence_class: Optional[DivergenceClass]
    layer: Optional[PipelineLayer]
    diff: CanonicalDiff
    detection_latency_ms: float
    evaluated_at_ns: int
    trigger_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "is_alert": self.is_alert,
            "key": self.key,
            "divergence_class": self.divergence_class.value if self.divergence_class else None,
            "layer": self.layer.value if self.layer else None,
            "diff": self.diff.to_dict(),
            "detection_latency_ms": round(self.detection_latency_ms, 4),
            "evaluated_at_ns": self.evaluated_at_ns,
            "trigger_reason": self.trigger_reason,
        }
