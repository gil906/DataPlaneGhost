"""DataPlaneGhost Formal Cross-Layer Verifier & 5-Layer Localizer.

Implements Equations (1)-(6), Algorithm 1 verification stage, Lemma 1
(Quiescent FPR < 0.1%), and Theorem 1 (Liveness under Continuous Flap Churn):
  - Pi_ctrl_to_fib(evpn_rib, underlay_rib, neigh_table) -> CanonicalTuple
  - RevDep(u) reverse causal dependency index
  - Adaptive settling bound Delta_s(k) = min(500 ms, P99_commit + 3 * sigma_commit)
  - Admissible historical projection ring buffer H(k, t)
  - Anti-churn liveness guard E_empty(k, t) with T_max_churn = 2.0 s
  - Equation (6) Alert(k, t) with 5-class classification and 5-layer attribution
  - Ablated mode (ablated=True) disabling RevDep & H(k, t) for baseline comparison
"""

from __future__ import annotations

import math
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from .models import (
    AlertRecord,
    CanonicalDiff,
    CanonicalTuple,
    DivergenceClass,
    MonotonicEvent,
    PipelineLayer,
    monotonic_ns,
    normalize_ip,
    normalize_mac,
)


NS_PER_MS = 1_000_000
NS_PER_SEC = 1_000_000_000
MAX_DELTA_S_NS = 500 * NS_PER_MS        # 500 ms hard upper bound (Eq. 4)
MIN_DELTA_S_NS = 10 * NS_PER_MS         # 10 ms lower floor
DEFAULT_BOOTSTRAP_DELTA_NS = 250 * NS_PER_MS
T_MAX_CHURN_NS = 2 * NS_PER_SEC         # 2.0 s anti-churn liveness guard (Def. 3)


@dataclass(frozen=True)
class EVPNEntry:
    """Normalized EVPN Type-2 or Type-5 control-plane Loc-RIB record."""

    vrf: str
    vni: int
    key: str  # prefix (Type-5) or mac / mac|ip (Type-2)
    route_type: int  # 2 or 5
    remote_vtep: Optional[str] = None
    rmac: Optional[str] = None
    local_if: str = ""
    gw_ip: Optional[str] = None
    updated_at_ns: int = field(default_factory=monotonic_ns)


@dataclass(frozen=True)
class UnderlayRoute:
    """Normalized underlay IPv4/IPv6 ECMP route toward a VTEP loopback."""

    prefix: str  # e.g. "10.255.0.2/32" or "10.255.0.2"
    nexthops: Tuple[Tuple[str, str], ...]  # ((nh_ip, egress_if), ...)
    updated_at_ns: int = field(default_factory=monotonic_ns)


@dataclass(frozen=True)
class NeighEntry:
    """Normalized SVI ARP/ND neighbor resolution record."""

    vrf: str
    ip: str
    mac: Optional[str]
    egress_if: str
    pending: bool  # True for NUD_INCOMPLETE / NUD_PROBE / NUD_DELAY
    updated_at_ns: int = field(default_factory=monotonic_ns)


class RevDepIndex:
    """Reverse Causal Dependency Map (Equation 3):

    RevDep(u) = { k in K | u in vtep(k) U neigh(k) }
    O(1) per-dependency add, remove, and lookup.
    """

    def __init__(self) -> None:
        self._dep_to_keys: Dict[str, Set[str]] = {}
        self._key_to_deps: Dict[str, Set[str]] = {}

    def set_dependencies(self, overlay_key: str, deps: Iterable[str]) -> None:
        new_deps = {d for d in deps if d}
        old_deps = self._key_to_deps.get(overlay_key, set())
        for removed in old_deps - new_deps:
            bucket = self._dep_to_keys.get(removed)
            if bucket is not None:
                bucket.discard(overlay_key)
                if not bucket:
                    del self._dep_to_keys[removed]
        for added in new_deps - old_deps:
            self._dep_to_keys.setdefault(added, set()).add(overlay_key)
        if new_deps:
            self._key_to_deps[overlay_key] = new_deps
        else:
            self._key_to_deps.pop(overlay_key, None)

    def remove_key(self, overlay_key: str) -> None:
        self.set_dependencies(overlay_key, ())

    def affected_keys(self, dep: str) -> Set[str]:
        return set(self._dep_to_keys.get(dep, ()))

    def dependencies_of(self, overlay_key: str) -> Set[str]:
        return set(self._key_to_deps.get(overlay_key, ()))


class AdaptiveSettlingEstimator:
    """Online estimator for Equation (4):

    Delta_s(k) = min(500 ms, P99_commit + 3 * sigma_commit)
    """

    def __init__(
        self,
        bootstrap_delta_ns: int = DEFAULT_BOOTSTRAP_DELTA_NS,
        max_delta_ns: int = MAX_DELTA_S_NS,
        min_delta_ns: int = MIN_DELTA_S_NS,
        window_size: int = 512,
        min_samples: int = 20,
    ) -> None:
        self.bootstrap_delta_ns = int(bootstrap_delta_ns)
        self.max_delta_ns = int(max_delta_ns)
        self.min_delta_ns = int(min_delta_ns)
        self.min_samples = int(min_samples)
        self._samples: Deque[int] = deque(maxlen=window_size)

    def record_commit_latency_ns(self, latency_ns: int) -> None:
        if latency_ns >= 0:
            self._samples.append(int(latency_ns))

    def delta_s_ns(self) -> int:
        if len(self._samples) < self.min_samples:
            return min(self.max_delta_ns, max(self.min_delta_ns, self.bootstrap_delta_ns))
        ordered = sorted(self._samples)
        n = len(ordered)
        p99_idx = min(n - 1, int(math.ceil(0.99 * n)) - 1)
        p99 = ordered[p99_idx]
        mean = sum(ordered) / n
        var = sum((x - mean) ** 2 for x in ordered) / n
        sigma = math.sqrt(var)
        est = int(p99 + 3.0 * sigma)
        return min(self.max_delta_ns, max(self.min_delta_ns, est))


class KeyHistoryBuffer:
    """Bounded monotonic ring buffer for H(k, t), U(k, t), and E_empty(k, t)."""

    def __init__(self, max_entries: int = 2048, retention_ns: int = 10 * NS_PER_SEC) -> None:
        self._ctrl_snapshots: Deque[Tuple[int, Optional[CanonicalTuple]]] = deque(maxlen=max_entries)
        self._update_times: Deque[int] = deque(maxlen=max_entries)
        self._retention_ns = retention_ns
        self.dp_empty_since_ns: Optional[int] = None
        self.first_divergent_ns: Optional[int] = None

    def record_ctrl(self, ts_ns: int, projection: Optional[CanonicalTuple]) -> None:
        self._ctrl_snapshots.append((ts_ns, projection))
        self._update_times.append(ts_ns)
        self._prune(ts_ns)

    def _prune(self, now_ns: int) -> None:
        cutoff = now_ns - self._retention_ns
        # Keep at least one snapshot at or before cutoff so pre-window state is preserved
        while len(self._ctrl_snapshots) > 1 and self._ctrl_snapshots[1][0] <= cutoff:
            self._ctrl_snapshots.popleft()
        while self._update_times and self._update_times[0] < cutoff:
            self._update_times.popleft()

    def state_at(self, tau_ns: int) -> Optional[CanonicalTuple]:
        """Return active control projection at exact monotonic timestamp tau_ns."""
        active: Optional[CanonicalTuple] = None
        for ts, proj in self._ctrl_snapshots:
            if ts <= tau_ns:
                active = proj
            else:
                break
        return active

    def admissible_set(self, now_ns: int, delta_s_ns: int) -> Set[Optional[CanonicalTuple]]:
        """Compute H(k, t) = { Pi(S_ctrl(k, tau)) | tau in [t - Delta_s(k), t] } (Eq. 5)."""
        win_start = now_ns - delta_s_ns
        admissible: Set[Optional[CanonicalTuple]] = set()
        # State active at the left boundary tau = t - Delta_s(k)
        admissible.add(self.state_at(win_start))
        # Plus every control state entered within (t - Delta_s(k), t]
        for ts, proj in self._ctrl_snapshots:
            if win_start < ts <= now_ns:
                admissible.add(proj)
        return admissible

    def recent_updates(self, now_ns: int, delta_s_ns: int) -> List[int]:
        """Compute U(k, t): control update timestamps within [t - Delta_s(k), t]."""
        win_start = now_ns - delta_s_ns
        return [ts for ts in self._update_times if win_start <= ts <= now_ns]

    def has_nonempty_in_interval(self, start_ns: int, end_ns: int) -> bool:
        """Check whether Pi(S_ctrl(k, tau)) != None for at least one tau in [start_ns, end_ns]."""
        if self.state_at(start_ns) is not None:
            return True
        for ts, proj in self._ctrl_snapshots:
            if start_ns < ts <= end_ns and proj is not None:
                return True
        return False

    def check_e_empty(
        self,
        now_ns: int,
        dp_state: Optional[CanonicalTuple],
        delta_s_ns: int,
        t_max_churn_ns: int = T_MAX_CHURN_NS,
    ) -> bool:
        """Evaluate anti-churn liveness guard E_empty(k, t) (Definition 3 / Theorem 1).

        True iff Phi_dp == None continuously over [t - T_max_churn, t] AND
        Pi_ctrl != None at least once in every sub-interval of length Delta_s(k).
        """
        if dp_state is not None:
            self.dp_empty_since_ns = None
            return False
        if self.dp_empty_since_ns is None:
            self.dp_empty_since_ns = now_ns
            return False
        if (now_ns - self.dp_empty_since_ns) < t_max_churn_ns:
            return False

        step = max(1, int(delta_s_ns))
        cursor = now_ns - t_max_churn_ns
        while cursor < now_ns:
            sub_end = min(now_ns, cursor + step)
            if not self.has_nonempty_in_interval(cursor, sub_end):
                return False
            cursor = sub_end
        return True


def Pi_ctrl_to_fib(
    key: str,
    evpn_rib: Mapping[str, EVPNEntry],
    underlay_rib: Mapping[str, UnderlayRoute],
    neigh_table: Mapping[str, NeighEntry],
) -> Optional[CanonicalTuple]:
    """OID-invariant control-to-FIB projection homomorphism Pi_{ctrl->fib} (Definition 1).

    Resolves EVPN Type-2/Type-5 entries recursively against underlay VTEP ECMP
    reachability and local SVI ARP/ND neighbor resolution (PENDING_NEIGH).
    """
    evpn = evpn_rib.get(key)
    if evpn is not None:
        vtep = normalize_ip(evpn.remote_vtep)
        if vtep is not None:
            # Remote EVPN route: resolve underlay ECMP next-hops toward remote VTEP
            underlay = underlay_rib.get(vtep) or underlay_rib.get(f"{vtep}/32")
            if underlay is None or not underlay.nexthops:
                # Remote VTEP unreachable in underlay -> cannot install FIB entry
                return None
            pending = False
            for nh_ip, _egress_if in underlay.nexthops:
                n_rec = neigh_table.get(nh_ip)
                if n_rec is not None and n_rec.pending:
                    pending = True
            return CanonicalTuple.create(
                vrf=evpn.vrf,
                vni=evpn.vni,
                key=evpn.key,
                nh_multiset=underlay.nexthops,
                encap_vtep=vtep,
                rmac=evpn.rmac,
                pending_neigh=pending,
            )

        # Local host / SVI route (v_encap = bottom / None)
        neigh_ip = evpn.gw_ip or (evpn.key.split("|", 1)[1] if "|" in evpn.key else evpn.key.split("/", 1)[0])
        n_rec = neigh_table.get(neigh_ip)
        pending = n_rec.pending if n_rec is not None else False
        egress_if = (n_rec.egress_if if n_rec is not None else evpn.local_if)
        nhs = [(neigh_ip, egress_if)] if (neigh_ip and egress_if) else []
        return CanonicalTuple.create(
            vrf=evpn.vrf,
            vni=evpn.vni,
            key=evpn.key,
            nh_multiset=nhs,
            encap_vtep=None,
            rmac=None,
            pending_neigh=pending,
        )

    # Pure underlay IPv4/IPv6 route
    u_route = underlay_rib.get(key)
    if u_route is not None and u_route.nexthops:
        pending = any(
            (neigh_table.get(nh_ip) is not None and neigh_table[nh_ip].pending)
            for nh_ip, _ in u_route.nexthops
        )
        return CanonicalTuple.create(
            vrf="default",
            vni=0,
            key=u_route.prefix,
            nh_multiset=u_route.nexthops,
            encap_vtep=None,
            rmac=None,
            pending_neigh=pending,
        )

    return None


def compute_diff(
    key: str,
    ctrl: Optional[CanonicalTuple],
    dp: Optional[CanonicalTuple],
) -> CanonicalDiff:
    """Compute symmetric structural delta D(k, t) (Equation 2)."""
    if ctrl == dp:
        return CanonicalDiff(key=key, ctrl=ctrl, dp=dp, changed_fields=())
    if ctrl is None or dp is None:
        return CanonicalDiff(key=key, ctrl=ctrl, dp=dp, changed_fields=("presence",))
    changed: List[str] = []
    for fld in ("vrf", "vni", "key", "nh_multiset", "encap_vtep", "rmac", "pending_neigh"):
        if getattr(ctrl, fld) != getattr(dp, fld):
            changed.append(fld)
    return CanonicalDiff(key=key, ctrl=ctrl, dp=dp, changed_fields=tuple(changed))


def classify_divergence(
    ctrl: Optional[CanonicalTuple],
    dp: Optional[CanonicalTuple],
) -> Optional[DivergenceClass]:
    """Classify non-empty D(k, t) into the 5 formal fault classes (Definition 2)."""
    if ctrl == dp:
        return None
    if ctrl is not None and dp is None:
        return DivergenceClass.MISSING_FIB_FDB
    if ctrl is None and dp is not None:
        return DivergenceClass.ORPHAN_STALE
    assert ctrl is not None and dp is not None
    if ctrl.vrf != dp.vrf or ctrl.vni != dp.vni:
        return DivergenceClass.VNI_VRF_LEAK
    if ctrl.encap_vtep != dp.encap_vtep or ctrl.rmac != dp.rmac:
        return DivergenceClass.WRONG_VTEP_RMAC_ENCAP
    return DivergenceClass.PARTIAL_ECMP_NHG


def localize_layer(
    key: str,
    expected_ctrl: Optional[CanonicalTuple],
    dp_tuple: Optional[CanonicalTuple],
    bmp_state: Optional[Mapping[str, Optional[CanonicalTuple]]] = None,
    appl_db_state: Optional[Mapping[str, Optional[CanonicalTuple]]] = None,
    asic_db_state: Optional[Mapping[str, Optional[CanonicalTuple]]] = None,
    ebpf_events: Optional[Sequence[Mapping[str, Any]]] = None,
    rtnl_state: Optional[Mapping[str, Optional[CanonicalTuple]]] = None,
    sai_errors: Optional[Sequence[Mapping[str, Any]]] = None,
) -> PipelineLayer:
    """Attribute a verified divergence to one of the 5 ordered pipeline checkpoints.

    Order: BGPD -> ZEBRA_FPMSYNCD -> ORCHAGENT -> SYNCD_SAI -> KERNEL_VXLAN_FDB.
    """
    # 1. Explicit kernel eBPF control/error-path evidence (fexit ret != 0 or kfree_skb drop)
    if ebpf_events:
        for evt in ebpf_events:
            if evt.get("key") in (None, "*", key) or evt.get("dst") == key.split("/", 1)[0]:
                if evt.get("event_kind") in ("fexit_err", "kfree_skb") or int(evt.get("ret", 0)) != 0:
                    return PipelineLayer.KERNEL_VXLAN_FDB

    # 2. Explicit SAI RPC error evidence (e.g. SAI_STATUS_TABLE_FULL / INSUFFICIENT_RESOURCES)
    if sai_errors:
        for err in sai_errors:
            if err.get("key") in (None, "*", key):
                return PipelineLayer.SYNCD_SAI

    # 3. Walk the 5 ordered checkpoints top-down to find the first divergent handoff
    if bmp_state is not None:
        bmp_val = bmp_state.get(key)
        if bmp_val != expected_ctrl:
            return PipelineLayer.BGPD

    if appl_db_state is not None:
        appl_val = appl_db_state.get(key)
        if appl_val != expected_ctrl:
            return PipelineLayer.ZEBRA_FPMSYNCD

    if asic_db_state is not None:
        asic_val = asic_db_state.get(key)
        if asic_val != expected_ctrl:
            return PipelineLayer.ORCHAGENT
        # APPL_DB and ASIC_DB both match expected_ctrl, yet dp_tuple diverges -> SYNCD_SAI or KERNEL
        if rtnl_state is not None and rtnl_state.get(key) != expected_ctrl:
            return PipelineLayer.KERNEL_VXLAN_FDB
        return PipelineLayer.SYNCD_SAI

    if rtnl_state is not None:
        rtnl_val = rtnl_state.get(key)
        if rtnl_val != expected_ctrl:
            return PipelineLayer.KERNEL_VXLAN_FDB

    # Fallback when only BMP + DP are available (e.g., FRR Linux leaf without SONiC Redis)
    if dp_tuple is None and expected_ctrl is not None:
        return PipelineLayer.ZEBRA_FPMSYNCD
    return PipelineLayer.KERNEL_VXLAN_FDB


class DataPlaneGhostVerifier:
    """Stateful cross-layer verifier implementing Equations (1)-(6) and Algorithm 1."""

    def __init__(
        self,
        bootstrap_delta_ns: int = DEFAULT_BOOTSTRAP_DELTA_NS,
        t_max_churn_ns: int = T_MAX_CHURN_NS,
        ablated: bool = False,
    ) -> None:
        self.ablated = bool(ablated)
        self.t_max_churn_ns = int(t_max_churn_ns)
        self.settling = AdaptiveSettlingEstimator(bootstrap_delta_ns=bootstrap_delta_ns)
        self.revdep = RevDepIndex()

        # Control-plane tables
        self.evpn_rib: Dict[str, EVPNEntry] = {}
        self.underlay_rib: Dict[str, UnderlayRoute] = {}
        self.neigh_table: Dict[str, NeighEntry] = {}

        # Data-plane canonical table & optional intermediate layer checkpoints
        self.dp_state: Dict[str, CanonicalTuple] = {}
        self.bmp_state: Dict[str, Optional[CanonicalTuple]] = {}
        self.appl_db_state: Dict[str, Optional[CanonicalTuple]] = {}
        self.asic_db_state: Dict[str, Optional[CanonicalTuple]] = {}
        self.rtnl_state: Dict[str, Optional[CanonicalTuple]] = {}
        self.ebpf_events: List[Dict[str, Any]] = []
        self.sai_errors: List[Dict[str, Any]] = []

        # Per-key monotonic history buffers
        self._history: Dict[str, KeyHistoryBuffer] = {}
        self._last_ctrl_ts: Dict[str, int] = {}
        self._last_calibrated_ctrl_ts: Dict[str, int] = {}

    def _buf(self, key: str) -> KeyHistoryBuffer:
        buf = self._history.get(key)
        if buf is None:
            buf = KeyHistoryBuffer()
            self._history[key] = buf
        return buf

    def _extract_deps(self, entry: EVPNEntry) -> Set[str]:
        deps: Set[str] = set()
        vtep = normalize_ip(entry.remote_vtep)
        if vtep:
            deps.add(vtep)
            u = self.underlay_rib.get(vtep) or self.underlay_rib.get(f"{vtep}/32")
            if u:
                for nh_ip, _ in u.nexthops:
                    if nh_ip:
                        deps.add(nh_ip)
        else:
            neigh_ip = entry.gw_ip or (
                entry.key.split("|", 1)[1] if "|" in entry.key else entry.key.split("/", 1)[0]
            )
            if neigh_ip:
                deps.add(neigh_ip)
        return deps

    def _record_key_projection(self, key: str, ts_ns: int) -> Optional[CanonicalTuple]:
        proj = Pi_ctrl_to_fib(key, self.evpn_rib, self.underlay_rib, self.neigh_table)
        self._buf(key).record_ctrl(ts_ns, proj)
        self._last_ctrl_ts[key] = ts_ns
        self.bmp_state[key] = proj
        return proj

    def upsert_evpn(self, entry: EVPNEntry, ts_ns: Optional[int] = None) -> Optional[CanonicalTuple]:
        stamp = ts_ns if ts_ns is not None else entry.updated_at_ns
        self.evpn_rib[entry.key] = entry
        if not self.ablated:
            self.revdep.set_dependencies(entry.key, self._extract_deps(entry))
        return self._record_key_projection(entry.key, stamp)

    def withdraw_evpn(self, key: str, ts_ns: Optional[int] = None) -> None:
        stamp = ts_ns if ts_ns is not None else monotonic_ns()
        self.evpn_rib.pop(key, None)
        if not self.ablated:
            self.revdep.remove_key(key)
        self._record_key_projection(key, stamp)

    def upsert_underlay(self, route: UnderlayRoute, ts_ns: Optional[int] = None) -> Set[str]:
        """Update underlay VTEP route and propagate via RevDep(u) to all dependent overlay keys."""
        stamp = ts_ns if ts_ns is not None else route.updated_at_ns
        self.underlay_rib[route.prefix] = route
        bare_ip = route.prefix.split("/", 1)[0]
        self.underlay_rib[bare_ip] = route

        self._record_key_projection(route.prefix, stamp)
        affected: Set[str] = set()
        if not self.ablated:
            affected = self.revdep.affected_keys(bare_ip) | self.revdep.affected_keys(route.prefix)
            for ok in affected:
                evpn = self.evpn_rib.get(ok)
                if evpn is not None:
                    self.revdep.set_dependencies(ok, self._extract_deps(evpn))
                self._record_key_projection(ok, stamp)
        return affected

    def withdraw_underlay(self, prefix: str, ts_ns: Optional[int] = None) -> Set[str]:
        stamp = ts_ns if ts_ns is not None else monotonic_ns()
        bare_ip = prefix.split("/", 1)[0]
        self.underlay_rib.pop(prefix, None)
        self.underlay_rib.pop(bare_ip, None)
        self._record_key_projection(prefix, stamp)
        affected: Set[str] = set()
        if not self.ablated:
            affected = self.revdep.affected_keys(bare_ip) | self.revdep.affected_keys(prefix)
            for ok in affected:
                self._record_key_projection(ok, stamp)
        return affected

    def upsert_neigh(self, neigh: NeighEntry, ts_ns: Optional[int] = None) -> Set[str]:
        stamp = ts_ns if ts_ns is not None else neigh.updated_at_ns
        self.neigh_table[neigh.ip] = neigh
        affected: Set[str] = set()
        if not self.ablated:
            affected = self.revdep.affected_keys(neigh.ip)
            for ok in affected:
                self._record_key_projection(ok, stamp)
        return affected

    def update_dp(
        self,
        key: str,
        dp_tuple: Optional[CanonicalTuple],
        ts_ns: Optional[int] = None,
        layer: Optional[PipelineLayer] = None,
    ) -> None:
        """Record a data-plane observation and calibrate commit latency on unaliased commits."""
        stamp = ts_ns if ts_ns is not None else monotonic_ns()
        prev_dp = self.dp_state.get(key)
        if dp_tuple is not None:
            self.dp_state[key] = dp_tuple
        else:
            self.dp_state.pop(key, None)

        if layer == PipelineLayer.ZEBRA_FPMSYNCD:
            self.appl_db_state[key] = dp_tuple
        elif layer == PipelineLayer.ORCHAGENT:
            self.asic_db_state[key] = dp_tuple
        elif layer == PipelineLayer.KERNEL_VXLAN_FDB:
            self.rtnl_state[key] = dp_tuple

        buf = self._buf(key)
        if dp_tuple is None:
            if buf.dp_empty_since_ns is None:
                buf.dp_empty_since_ns = stamp
        else:
            buf.dp_empty_since_ns = None

        ctrl = Pi_ctrl_to_fib(key, self.evpn_rib, self.underlay_rib, self.neigh_table)
        if ctrl == dp_tuple:
            buf.first_divergent_ns = None
            last_ctrl = self._last_ctrl_ts.get(key)
            if (
                last_ctrl is not None
                and stamp >= last_ctrl
                and dp_tuple != prev_dp
                and self._last_calibrated_ctrl_ts.get(key) != last_ctrl
            ):
                # Guard against temporal aliasing during periodic oscillation faster than
                # commit lag: only ingest commit latency when last_ctrl is the sole control
                # mutation in [min(stamp - Delta_s, last_ctrl), stamp] and genuinely changed state.
                delta_s = self.settling.delta_s_ns()
                lookback = max(delta_s, stamp - last_ctrl)
                if (
                    len(buf.recent_updates(stamp, lookback)) == 1
                    and buf.state_at(last_ctrl - 1) != ctrl
                ):
                    self.settling.record_commit_latency_ns(stamp - last_ctrl)
                    self._last_calibrated_ctrl_ts[key] = last_ctrl
        elif buf.first_divergent_ns is None:
            buf.first_divergent_ns = stamp

    def evaluate(
        self,
        key: str,
        now_ns: Optional[int] = None,
        use_layer_snapshots: bool = False,
    ) -> AlertRecord:
        """Evaluate Equation (6) Alert(k, t) for key k at monotonic timestamp now_ns."""
        t = now_ns if now_ns is not None else monotonic_ns()
        delta_s = self.settling.delta_s_ns()
        ctrl = Pi_ctrl_to_fib(key, self.evpn_rib, self.underlay_rib, self.neigh_table)
        dp = self.dp_state.get(key)
        diff = compute_diff(key, ctrl, dp)
        buf = self._buf(key)

        if not diff.is_empty and buf.first_divergent_ns is None:
            buf.first_divergent_ns = t
        elif diff.is_empty:
            buf.first_divergent_ns = None

        u_recent = buf.recent_updates(t, delta_s)

        if self.ablated:
            # Ablated baseline: naive key-local quiescence (no RevDep, no H(k, t), no E_empty)
            is_alert = (len(u_recent) == 0) and (not diff.is_empty)
            reason = "ablated_quiescent_mismatch" if is_alert else ""
        else:
            # Full DataPlaneGhost Equation (6):
            #   Alert(k,t) = [Phi_dp not in H(k,t)]
            #                OR [U(k,t) == empty AND D(k,t) != empty]
            #                OR E_empty(k,t)
            h_set = buf.admissible_set(t, delta_s)
            not_in_h = dp not in h_set
            quiescent_mismatch = (len(u_recent) == 0) and (not diff.is_empty)
            e_empty = buf.check_e_empty(t, dp, delta_s, self.t_max_churn_ns)

            is_alert = not_in_h or quiescent_mismatch or e_empty
            reasons: List[str] = []
            if not_in_h:
                reasons.append("not_in_H")
            if quiescent_mismatch:
                reasons.append("quiescent_mismatch")
            if e_empty:
                reasons.append("E_empty_liveness")
            reason = "+".join(reasons)

        if not is_alert:
            return AlertRecord(
                is_alert=False,
                key=key,
                divergence_class=None,
                layer=None,
                diff=diff,
                detection_latency_ms=0.0,
                evaluated_at_ns=t,
                trigger_reason="",
            )

        div_class = classify_divergence(ctrl, dp)
        if div_class is None and dp is None:
            # E_empty triggered during an instant where ctrl momentarily withdrew
            div_class = DivergenceClass.MISSING_FIB_FDB

        layer = localize_layer(
            key=key,
            expected_ctrl=ctrl,
            dp_tuple=dp,
            bmp_state=self.bmp_state if (use_layer_snapshots and self.bmp_state) else None,
            appl_db_state=self.appl_db_state if self.appl_db_state else None,
            asic_db_state=self.asic_db_state if self.asic_db_state else None,
            ebpf_events=self.ebpf_events,
            rtnl_state=self.rtnl_state if self.rtnl_state else None,
            sai_errors=self.sai_errors,
        )

        start_ns = buf.first_divergent_ns if buf.first_divergent_ns is not None else t
        det_ms = max(0.0, (t - start_ns) / float(NS_PER_MS))
        return AlertRecord(
            is_alert=True,
            key=key,
            divergence_class=div_class,
            layer=layer,
            diff=diff,
            detection_latency_ms=det_ms,
            evaluated_at_ns=t,
            trigger_reason=reason,
        )

    def evaluate_all(self, now_ns: Optional[int] = None) -> List[AlertRecord]:
        t = now_ns if now_ns is not None else monotonic_ns()
        keys = sorted(set(self.evpn_rib.keys()) | set(self.dp_state.keys()))
        return [self.evaluate(k, now_ns=t) for k in keys]
