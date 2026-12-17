"""Focused unit tests for the DataPlaneGhost (T23) verification engine."""

from __future__ import annotations

import asyncio
import pathlib
import re
import socket
import struct
import subprocess
import sys

import pytest

LAB_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(LAB_ROOT) not in sys.path:
    sys.path.insert(0, str(LAB_ROOT))

from src.bmp_collector import (  # noqa: E402
    AFI_L2VPN,
    BGP_MARKER,
    BMP_VERSION,
    BMPCollectorServer,
    BMPMessageType,
    BMPPeerType,
    BMPStreamDecoder,
    SAFI_EVPN,
    encode_evpn_vni,
    parse_bmp_frame,
)
from src.models import (  # noqa: E402
    CanonicalTuple,
    DivergenceClass,
    PipelineLayer,
    monotonic_ns,
)
from src.rtnl_collector import (  # noqa: E402
    AF_BRIDGE,
    IFLA_IFNAME,
    IFLA_INFO_DATA,
    IFLA_INFO_KIND,
    IFLA_LINKINFO,
    IFLA_VRF_TABLE,
    IFLA_VXLAN_ID,
    NDA_DST,
    NDA_LLADDR,
    NDA_VNI,
    NLMSG_HDR_FMT,
    NLMSG_HDR_LEN,
    NUD_INCOMPLETE,
    NUD_REACHABLE,
    RTA_DST,
    RTA_GATEWAY,
    RTA_MULTIPATH,
    RTA_TABLE,
    RTM_NEWLINK,
    RTM_NEWNEIGH,
    RTM_NEWROUTE,
    RTMSG_HDR_FMT,
    RTNEXTHOP_FMT,
    NDMSG_HDR_FMT,
    IFINFOMSG_HDR_FMT,
    RTNLCollector,
    parse_nlmsg_stream,
)
from src.sonic_asic_collector import (  # noqa: E402
    ALLOWED_ASIC_PREFIXES,
    DEFAULT_LUA_PATH,
    MerkleTreeReconciler,
    canonicalize_sai_chain,
)
from src.verifier import (  # noqa: E402
    DataPlaneGhostVerifier,
    EVPNEntry,
    NS_PER_MS,
    NS_PER_SEC,
    NeighEntry,
    Pi_ctrl_to_fib,
    UnderlayRoute,
    classify_divergence,
    localize_layer,
)


# ---------------------------------------------------------------------------
# Helpers to synthesize RFC 7854 + RFC 9069 BMP v3 binary frames
# ---------------------------------------------------------------------------

def _make_bgp_attr(code: int, val: bytes, flags: int = 0x80) -> bytes:
    if len(val) > 255:
        return struct.pack("!BBH", flags | 0x10, code, len(val)) + val
    return struct.pack("!BBB", flags & ~0x10, code, len(val)) + val


def _make_bmp_loc_rib_frame(bgp_update_body: bytes, peer_type: int = BMPPeerType.LOC_RIB_INSTANCE) -> bytes:
    bgp_pdu = BGP_MARKER + struct.pack("!HB", 19 + len(bgp_update_body), 2) + bgp_update_body
    pph = (
        struct.pack("!BB", peer_type, 0x00)
        + struct.pack("!HHI", 0, 65001, 10010)  # RD 65001:10010
        + b"\x00" * 12 + socket.inet_pton(socket.AF_INET, "10.255.0.1")
        + struct.pack("!I", 65001)
        + socket.inet_pton(socket.AF_INET, "10.255.0.1")
        + struct.pack("!II", 1700000000, 123456)
    )
    body = pph + bgp_pdu
    hdr = struct.pack("!BIB", BMP_VERSION, 6 + len(body), BMPMessageType.ROUTE_MONITORING)
    return hdr + body


def _make_evpn_mp_reach(vtep_ip: str, nlri: bytes, rmac: str = "aa:bb:cc:dd:ee:01", rt_asn: int = 65001, rt_val: int = 10010) -> bytes:
    vtep_bytes = socket.inet_pton(socket.AF_INET, vtep_ip)
    mp_val = struct.pack("!HBB", AFI_L2VPN, SAFI_EVPN, 4) + vtep_bytes + b"\x00" + nlri
    rmac_bytes = bytes(int(x, 16) for x in rmac.split(":"))
    ec_rmac = bytes([0x06, 0x03]) + rmac_bytes
    ec_rt = struct.pack("!BBHI", 0x00, 0x02, rt_asn, rt_val)
    attrs = _make_bgp_attr(16, ec_rmac + ec_rt, flags=0xC0) + _make_bgp_attr(14, mp_val, flags=0x80)
    return struct.pack("!H", 0) + struct.pack("!H", len(attrs)) + attrs


def _rta(rtype: int, payload: bytes) -> bytes:
    length = 4 + len(payload)
    pad = ((length + 3) & ~3) - length
    return struct.pack("=HH", length, rtype) + payload + (b"\x00" * pad)


def _nlmsg(msg_type: int, payload: bytes) -> bytes:
    length = NLMSG_HDR_LEN + len(payload)
    pad = ((length + 3) & ~3) - length
    return struct.pack(NLMSG_HDR_FMT, length, msg_type, 0, 1, 0) + payload + (b"\x00" * pad)


# ---------------------------------------------------------------------------
# 1. RFC 9069 BMP Loc-RIB EVPN Type-2 / Type-3 / Type-5 + Underlay Parsing
# ---------------------------------------------------------------------------

def test_bmp_loc_rib_evpn_type2_type3_type5_and_underlay():
    # EVPN Type-2 (MAC/IP Advertisement with L2VNI 10010 & L3VNI 10099)
    rd = struct.pack("!HHI", 0, 65001, 10010)
    esi = b"\x00" * 10
    eth_tag = struct.pack("!I", 0)
    mac_bytes = bytes.fromhex("001122334455")
    ip_bytes = socket.inet_pton(socket.AF_INET, "10.10.1.50")
    t2_val = rd + esi + eth_tag + bytes([48]) + mac_bytes + bytes([32]) + ip_bytes + encode_evpn_vni(10010) + encode_evpn_vni(10099)
    t2_nlri = bytes([2, len(t2_val)]) + t2_val

    # EVPN Type-3 (Inclusive Multicast Ethernet Tag)
    t3_val = rd + eth_tag + bytes([32]) + socket.inet_pton(socket.AF_INET, "10.255.0.2")
    t3_nlri = bytes([3, len(t3_val)]) + t3_val

    # EVPN Type-5 (IP Prefix 10.20.0.0/24, GW 0.0.0.0, L3VNI 10099)
    t5_val = (
        rd + esi + eth_tag + bytes([24])
        + socket.inet_pton(socket.AF_INET, "10.20.0.0")
        + socket.inet_pton(socket.AF_INET, "0.0.0.0")
        + encode_evpn_vni(10099)
    )
    t5_nlri = bytes([5, len(t5_val)]) + t5_val

    frame_evpn = _make_bmp_loc_rib_frame(
        _make_evpn_mp_reach("10.255.0.2", t2_nlri + t3_nlri + t5_nlri, rmac="de:ad:be:ef:00:02")
    )

    # Underlay IPv4 Unicast 10.255.0.2/32 via 172.16.0.1
    nh_attr = _make_bgp_attr(3, socket.inet_pton(socket.AF_INET, "172.16.0.1"), flags=0x40)
    nlri_v4 = bytes([32]) + socket.inet_pton(socket.AF_INET, "10.255.0.2")
    body_v4 = struct.pack("!H", 0) + struct.pack("!H", len(nh_attr)) + nh_attr + nlri_v4
    frame_v4 = _make_bmp_loc_rib_frame(body_v4)

    # Test fragmented stream decoding
    decoder = BMPStreamDecoder()
    stream = frame_evpn + frame_v4
    parsed_frames = []
    for i in range(0, len(stream), 13):
        parsed_frames.extend(decoder.feed(stream[i : i + 13]))

    assert len(parsed_frames) == 2
    assert parsed_frames[0].per_peer is not None and parsed_frames[0].per_peer.is_loc_rib

    deltas = [d for f in parsed_frames for d in f.deltas]
    assert len(deltas) == 4
    by_fam = {d.family: d for d in deltas}

    assert by_fam["evpn_type2"].mac == "00:11:22:33:44:55"
    assert by_fam["evpn_type2"].ip == "10.10.1.50"
    assert by_fam["evpn_type2"].vni == 10010
    assert by_fam["evpn_type2"].l3_vni == 10099
    assert by_fam["evpn_type2"].next_hop == "10.255.0.2"
    assert by_fam["evpn_type2"].rmac == "de:ad:be:ef:00:02"
    assert "65001:10010" in by_fam["evpn_type2"].route_targets

    assert by_fam["evpn_type3"].ip == "10.255.0.2"

    assert by_fam["evpn_type5"].prefix == "10.20.0.0/24"
    assert by_fam["evpn_type5"].vni == 10099
    assert by_fam["evpn_type5"].next_hop == "10.255.0.2"
    assert by_fam["evpn_type5"].rmac == "de:ad:be:ef:00:02"

    assert by_fam["ipv4_unicast"].prefix == "10.255.0.2/32"
    assert by_fam["ipv4_unicast"].next_hop == "172.16.0.1"
    assert all(d.timestamp_ns > 0 and d.is_loc_rib for d in deltas)


def test_bmp_async_tcp_server_receives_loc_rib_frame():
    async def _run():
        received = []
        srv = BMPCollectorServer(host="127.0.0.1", port=0, on_delta=lambda d: received.append(d))
        await srv.start()
        try:
            rd = struct.pack("!HHI", 0, 65001, 10099)
            t5_val = (
                rd + (b"\x00" * 10) + struct.pack("!I", 0) + bytes([24])
                + socket.inet_pton(socket.AF_INET, "10.30.0.0")
                + socket.inet_pton(socket.AF_INET, "0.0.0.0")
                + encode_evpn_vni(10099)
            )
            frame = _make_bmp_loc_rib_frame(_make_evpn_mp_reach("10.255.0.3", bytes([5, len(t5_val)]) + t5_val))
            reader, writer = await asyncio.open_connection("127.0.0.1", srv.bound_port)
            writer.write(frame)
            await writer.drain()
            writer.close()
            await writer.wait_closed()
            await asyncio.sleep(0.05)
            assert srv.loc_rib_deltas == 1
            assert len(received) == 1
            assert received[0].prefix == "10.30.0.0/24"
        finally:
            await srv.stop()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 2. OID-Invariance & Unordered Next-Hop Multiset Equivalence
# ---------------------------------------------------------------------------

def test_pi_ctrl_oid_invariance_and_unordered_nh_multiset():
    evpn_rib = {
        "10.20.0.0/24": EVPNEntry(
            vrf="Vrf_T1",
            vni=10099,
            key="10.20.0.0/24",
            route_type=5,
            remote_vtep="10.255.0.2",
            rmac="AA-BB-CC-DD-EE-02",
        )
    }
    underlay_a = {
        "10.255.0.2": UnderlayRoute(
            prefix="10.255.0.2/32",
            nexthops=(("172.16.0.5", "eth2"), ("172.16.0.1", "eth1")),
        )
    }
    underlay_b = {
        "10.255.0.2": UnderlayRoute(
            prefix="10.255.0.2/32",
            nexthops=(("172.16.0.1", "eth1"), ("172.16.0.5", "eth2")),
        )
    }

    t_a = Pi_ctrl_to_fib("10.20.0.0/24", evpn_rib, underlay_a, {})
    t_b = Pi_ctrl_to_fib("10.20.0.0/24", evpn_rib, underlay_b, {})
    assert t_a is not None and t_a == t_b
    assert t_a.rmac == "aa:bb:cc:dd:ee:02"
    assert t_a.sha256_hex() == t_b.sha256_hex()

    # Verify PENDING_NEIGH propagation when an underlay next-hop is NUD_INCOMPLETE
    neigh = {"172.16.0.1": NeighEntry(vrf="default", ip="172.16.0.1", mac=None, egress_if="eth1", pending=True)}
    t_pend = Pi_ctrl_to_fib("10.20.0.0/24", evpn_rib, underlay_a, neigh)
    assert t_pend is not None and t_pend.pending_neigh is True
    assert t_pend != t_a


# ---------------------------------------------------------------------------
# 3. RevDep(u) Underlay ECMP Churn -> 0.0% FPR (vs Ablated Baseline FPs)
# ---------------------------------------------------------------------------

def test_revdep_underlay_churn_zero_fpr_vs_ablated():
    t0 = 100 * NS_PER_SEC
    full = DataPlaneGhostVerifier(bootstrap_delta_ns=300 * NS_PER_MS, ablated=False)
    ablated = DataPlaneGhostVerifier(bootstrap_delta_ns=300 * NS_PER_MS, ablated=True)

    # Install underlay VTEP 10.255.0.2 with 2-way ECMP and 50 dependent Type-5 routes
    u_old = UnderlayRoute("10.255.0.2/32", (("172.16.0.1", "eth1"), ("172.16.0.5", "eth2")), updated_at_ns=t0)
    for v in (full, ablated):
        v.upsert_underlay(u_old, ts_ns=t0)

    keys = [f"10.50.{i}.0/24" for i in range(50)]
    for idx, k in enumerate(keys):
        entry = EVPNEntry("Vrf_T1", 10099, k, 5, remote_vtep="10.255.0.2", rmac="aa:bb:cc:dd:ee:02", updated_at_ns=t0)
        # Realistic stochastic commit latency distribution: 40ms..138ms -> Delta_s ~ 220ms
        commit_lag_ns = (40 + (idx * 2)) * NS_PER_MS
        for v in (full, ablated):
            proj = v.upsert_evpn(entry, ts_ns=t0)
            v.update_dp(k, proj, ts_ns=t0 + commit_lag_ns)

    assert 150 * NS_PER_MS <= full.settling.delta_s_ns() <= 500 * NS_PER_MS

    # 5 seconds later, underlay spine link flaps (ECMP drops eth2); DP lags by 80ms (< Delta_s)
    t_churn = t0 + 5 * NS_PER_SEC
    u_new = UnderlayRoute("10.255.0.2/32", (("172.16.0.1", "eth1"),), updated_at_ns=t_churn)
    affected = full.upsert_underlay(u_new, ts_ns=t_churn)
    ablated.upsert_underlay(u_new, ts_ns=t_churn)
    assert len(affected) == 50

    t_check = t_churn + 80 * NS_PER_MS
    full_fps = sum(1 for k in keys if full.evaluate(k, now_ns=t_check).is_alert)
    ablated_fps = sum(1 for k in keys if ablated.evaluate(k, now_ns=t_check).is_alert)

    # Full DataPlaneGhost MUST achieve 0.0% FPR during benign underlay settling
    assert full_fps == 0
    # Ablated baseline (no RevDep, no H(k,t)) suffers 100% false positives on dependent overlay keys
    assert ablated_fps == 50


# ---------------------------------------------------------------------------
# 4. Theorem 1: Liveness under Continuous 300 ms Overlay Flapping
# ---------------------------------------------------------------------------

def test_theorem1_liveness_nonempty_300ms_flap_under_500ms():
    """Sub-case (a): 300 ms alternation between two non-empty VTEPs + silent FIB drop."""
    t0 = 200 * NS_PER_SEC
    v = DataPlaneGhostVerifier(bootstrap_delta_ns=500 * NS_PER_MS, ablated=False)
    v.upsert_underlay(UnderlayRoute("10.255.0.2/32", (("172.16.0.1", "eth1"),)), ts_ns=t0)
    v.upsert_underlay(UnderlayRoute("10.255.0.3/32", (("172.16.0.5", "eth2"),)), ts_ns=t0)

    k = "10.60.1.0/24"
    e1 = EVPNEntry("Vrf_T1", 10099, k, 5, remote_vtep="10.255.0.2", rmac="aa:bb:cc:dd:ee:02")
    e2 = EVPNEntry("Vrf_T1", 10099, k, 5, remote_vtep="10.255.0.3", rmac="aa:bb:cc:dd:ee:03")

    p1 = v.upsert_evpn(e1, ts_ns=t0)
    v.update_dp(k, p1, ts_ns=t0 + 10 * NS_PER_MS)

    # Flap continuously every 300 ms for 1.5s, then inject silent FIB drop at t_drop
    t = t0 + 1 * NS_PER_SEC
    for step in range(5):
        v.upsert_evpn(e2 if step % 2 == 0 else e1, ts_ns=t)
        t += 300 * NS_PER_MS

    t_drop = t
    v.update_dp(k, None, ts_ns=t_drop)  # Silent FIB drop!
    v.upsert_evpn(e2, ts_ns=t_drop + 100 * NS_PER_MS)  # Flap continues

    res = v.evaluate(k, now_ns=t_drop + 150 * NS_PER_MS)
    assert res.is_alert is True
    assert res.divergence_class == DivergenceClass.MISSING_FIB_FDB
    assert res.detection_latency_ms <= 500.0
    assert "not_in_H" in res.trigger_reason


def test_theorem1_liveness_withdraw_readd_300ms_flap_under_2s():
    """Sub-case (b): 300 ms withdraw/re-add oscillation + permanent silent FIB drop."""
    t0 = 300 * NS_PER_SEC
    v = DataPlaneGhostVerifier(bootstrap_delta_ns=500 * NS_PER_MS, ablated=False)
    v.upsert_underlay(UnderlayRoute("10.255.0.2/32", (("172.16.0.1", "eth1"),)), ts_ns=t0)

    k = "10.70.1.0/24"
    e1 = EVPNEntry("Vrf_T1", 10099, k, 5, remote_vtep="10.255.0.2", rmac="aa:bb:cc:dd:ee:02")
    p1 = v.upsert_evpn(e1, ts_ns=t0)
    v.update_dp(k, p1, ts_ns=t0 + 10 * NS_PER_MS)

    # Inject permanent silent FIB drop at t_drop while control oscillates withdraw/add every 300 ms
    t_drop = t0 + 1 * NS_PER_SEC
    v.update_dp(k, None, ts_ns=t_drop)

    detected_at = None
    for step in range(1, 12):
        now = t_drop + step * 250 * NS_PER_MS
        if step % 2 == 1:
            v.withdraw_evpn(k, ts_ns=now - 50 * NS_PER_MS)
        else:
            v.upsert_evpn(e1, ts_ns=now - 50 * NS_PER_MS)
        res = v.evaluate(k, now_ns=now)
        if res.is_alert:
            detected_at = now
            assert "E_empty_liveness" in res.trigger_reason
            assert res.divergence_class == DivergenceClass.MISSING_FIB_FDB
            break

    assert detected_at is not None
    assert (detected_at - t_drop) <= 2 * NS_PER_SEC


def test_periodic_oscillation_faster_than_commit_lag_no_delta_collapse():
    """Regression: periodic 16 ms oscillation with 35 ms commit lag must not alias Delta_s."""
    t0 = 400 * NS_PER_SEC
    v = DataPlaneGhostVerifier(bootstrap_delta_ns=250 * NS_PER_MS, ablated=False)
    v.upsert_underlay(UnderlayRoute("10.255.0.2/32", (("172.16.0.1", "eth1"),)), ts_ns=t0)
    v.upsert_underlay(UnderlayRoute("10.255.0.3/32", (("172.16.0.5", "eth2"),)), ts_ns=t0)

    # Calibrate settling estimator with 40 unaliased commits around 30..45 ms (P99+3*sigma ~ 58 ms)
    for i in range(40):
        ck = f"10.75.{i}.0/24"
        ce = EVPNEntry("Vrf_T1", 10099, ck, 5, remote_vtep="10.255.0.2", rmac="aa:bb:cc:dd:ee:02")
        proj = v.upsert_evpn(ce, ts_ns=t0)
        lag_ms = 30 + (i % 16)
        v.update_dp(ck, proj, ts_ns=t0 + lag_ms * NS_PER_MS)

    delta_before = v.settling.delta_s_ns()
    assert delta_before >= 50 * NS_PER_MS

    # Now oscillate 10 keys between VTEP .2 and VTEP .3 every 16 ms while DP commits lag 35 ms
    osc_keys = [f"10.76.{i}.0/24" for i in range(10)]
    e_a = {k: EVPNEntry("Vrf_T1", 10099, k, 5, remote_vtep="10.255.0.2", rmac="aa:bb:cc:dd:ee:02") for k in osc_keys}
    e_b = {k: EVPNEntry("Vrf_T1", 10099, k, 5, remote_vtep="10.255.0.3", rmac="aa:bb:cc:dd:ee:03") for k in osc_keys}

    # Initial quiescent install of all 10 oscillating keys
    t_init = t0 + 2 * NS_PER_SEC
    for k in osc_keys:
        p = v.upsert_evpn(e_a[k], ts_ns=t_init)
        v.update_dp(k, p, ts_ns=t_init + 35 * NS_PER_MS)

    # Event-driven simulation: 80 cycles x 16 ms period, DP commits every control update after 35 ms
    t_start = t0 + 5 * NS_PER_SEC
    period_ns = 16 * NS_PER_MS
    commit_lag_ns = 35 * NS_PER_MS
    pending_dp = []  # (commit_ts_ns, key, proj)
    fp_alerts = 0
    total_evals = 0

    for cyc in range(80):
        t_now = t_start + cyc * period_ns
        # Apply any DP commits due at or before t_now
        still_pending = []
        for cts, pk, pproj in pending_dp:
            if cts <= t_now:
                v.update_dp(pk, pproj, ts_ns=cts)
            else:
                still_pending.append((cts, pk, pproj))
        pending_dp = still_pending

        use_b = (cyc % 2 == 0)
        for k in osc_keys:
            proj = v.upsert_evpn(e_b[k] if use_b else e_a[k], ts_ns=t_now)
            pending_dp.append((t_now + commit_lag_ns, k, proj))

        # Evaluate mid-cycle (t_now + 8 ms) and just after delayed commits land
        for check_t in (t_now + 8 * NS_PER_MS, t_now + 12 * NS_PER_MS):
            still_pending = []
            for cts, pk, pproj in pending_dp:
                if cts <= check_t:
                    v.update_dp(pk, pproj, ts_ns=cts)
                else:
                    still_pending.append((cts, pk, pproj))
            pending_dp = still_pending
            for k in osc_keys:
                total_evals += 1
                if v.evaluate(k, now_ns=check_t).is_alert:
                    fp_alerts += 1

    # Drain final commits and verify quiescent settling
    t_end = t_start + 80 * period_ns + commit_lag_ns + 10 * NS_PER_MS
    for cts, pk, pproj in sorted(pending_dp, key=lambda x: x[0]):
        v.update_dp(pk, pproj, ts_ns=cts)
    for k in osc_keys:
        total_evals += 1
        if v.evaluate(k, now_ns=t_end).is_alert:
            fp_alerts += 1

    delta_after = v.settling.delta_s_ns()
    assert delta_after >= 50 * NS_PER_MS, f"Delta_s collapsed under periodic aliasing: {delta_after / NS_PER_MS:.1f} ms"
    assert fp_alerts == 0, f"Expected 0 FPs across {total_evals} evaluations, got {fp_alerts}"

    # Verify liveness is preserved: a real silent FIB drop still alerts immediately
    v.update_dp(osc_keys[0], None, ts_ns=t_end + 10 * NS_PER_MS)
    drop_alert = v.evaluate(osc_keys[0], now_ns=t_end + 20 * NS_PER_MS)
    assert drop_alert.is_alert is True
    assert drop_alert.divergence_class == DivergenceClass.MISSING_FIB_FDB


# ---------------------------------------------------------------------------
# 5. 5-Class Divergence Classification & 5-Layer Localization
# ---------------------------------------------------------------------------

def test_five_divergence_classes_and_five_pipeline_layers():
    base = CanonicalTuple.create(
        "Vrf_T1", 10099, "10.80.1.0/24",
        [("172.16.0.1", "eth1"), ("172.16.0.5", "eth2")],
        encap_vtep="10.255.0.2", rmac="aa:bb:cc:dd:ee:02",
    )
    partial_ecmp = CanonicalTuple.create(
        "Vrf_T1", 10099, "10.80.1.0/24",
        [("172.16.0.1", "eth1")],
        encap_vtep="10.255.0.2", rmac="aa:bb:cc:dd:ee:02",
    )
    wrong_rmac = CanonicalTuple.create(
        "Vrf_T1", 10099, "10.80.1.0/24",
        [("172.16.0.1", "eth1"), ("172.16.0.5", "eth2")],
        encap_vtep="10.255.0.2", rmac="de:ad:00:00:00:99",
    )
    vrf_leak = CanonicalTuple.create(
        "Vrf_T2", 10099, "10.80.1.0/24",
        [("172.16.0.1", "eth1"), ("172.16.0.5", "eth2")],
        encap_vtep="10.255.0.2", rmac="aa:bb:cc:dd:ee:02",
    )

    assert classify_divergence(base, None) == DivergenceClass.MISSING_FIB_FDB
    assert classify_divergence(None, base) == DivergenceClass.ORPHAN_STALE
    assert classify_divergence(base, partial_ecmp) == DivergenceClass.PARTIAL_ECMP_NHG
    assert classify_divergence(base, wrong_rmac) == DivergenceClass.WRONG_VTEP_RMAC_ENCAP
    assert classify_divergence(base, vrf_leak) == DivergenceClass.VNI_VRF_LEAK

    k = base.key
    # Layer 1: BGPD
    assert localize_layer(k, base, None, bmp_state={k: None}) == PipelineLayer.BGPD
    # Layer 2: ZEBRA_FPMSYNCD
    assert localize_layer(k, base, None, bmp_state={k: base}, appl_db_state={k: None}) == PipelineLayer.ZEBRA_FPMSYNCD
    # Layer 3: ORCHAGENT
    assert localize_layer(
        k, base, None, bmp_state={k: base}, appl_db_state={k: base}, asic_db_state={k: None}
    ) == PipelineLayer.ORCHAGENT
    # Layer 4: SYNCD_SAI
    assert localize_layer(
        k, base, None, bmp_state={k: base}, appl_db_state={k: base}, asic_db_state={k: base},
        sai_errors=[{"key": k, "status": "SAI_STATUS_TABLE_FULL"}],
    ) == PipelineLayer.SYNCD_SAI
    # Layer 5: KERNEL_VXLAN_FDB
    assert localize_layer(
        k, base, None, bmp_state={k: base}, appl_db_state={k: base}, asic_db_state={k: base},
        ebpf_events=[{"event_kind": "fexit_err", "func": "fib_table_insert", "ret": -12, "dst": "10.80.1.0"}],
    ) == PipelineLayer.KERNEL_VXLAN_FDB


# ---------------------------------------------------------------------------
# 6. RTNETLINK Binary Parser & Explicit ENOBUFS Recovery
# ---------------------------------------------------------------------------

def test_rtnl_binary_parsing_and_enobufs_recovery():
    # Build RTM_NEWLINK (VRF table 1001 + VXLAN vni 10010)
    vrf_data = _rta(IFLA_VRF_TABLE, struct.pack("=I", 1001))
    vrf_li = _rta(IFLA_INFO_KIND, b"vrf\x00") + _rta(IFLA_INFO_DATA, vrf_data)
    link_vrf = _nlmsg(
        RTM_NEWLINK,
        struct.pack(IFINFOMSG_HDR_FMT, socket.AF_UNSPEC, 0, 0, 10, 0, 0)
        + _rta(IFLA_IFNAME, b"Vrf_T1\x00")
        + _rta(IFLA_LINKINFO, vrf_li),
    )

    vx_data = _rta(IFLA_VXLAN_ID, struct.pack("=I", 10010))
    vx_li = _rta(IFLA_INFO_KIND, b"vxlan\x00") + _rta(IFLA_INFO_DATA, vx_data)
    link_vxlan = _nlmsg(
        RTM_NEWLINK,
        struct.pack(IFINFOMSG_HDR_FMT, socket.AF_UNSPEC, 0, 0, 11, 0, 0)
        + _rta(IFLA_IFNAME, b"vxlan10010\x00")
        + _rta(IFLA_LINKINFO, vx_li),
    )

    # Build RTM_NEWROUTE with RTA_MULTIPATH ECMP in table 1001
    nh1_sub = _rta(RTA_GATEWAY, socket.inet_pton(socket.AF_INET, "172.16.0.1"))
    nh1 = struct.pack(RTNEXTHOP_FMT, 8 + len(nh1_sub), 0, 0, 2) + nh1_sub
    nh2_sub = _rta(RTA_GATEWAY, socket.inet_pton(socket.AF_INET, "172.16.0.5"))
    nh2 = struct.pack(RTNEXTHOP_FMT, 8 + len(nh2_sub), 0, 0, 3) + nh2_sub
    rt_msg = _nlmsg(
        RTM_NEWROUTE,
        struct.pack(RTMSG_HDR_FMT, socket.AF_INET, 24, 0, 0, 0, 186, 0, 1, 0)
        + _rta(RTA_TABLE, struct.pack("=I", 1001))
        + _rta(RTA_DST, socket.inet_pton(socket.AF_INET, "10.90.1.0"))
        + _rta(RTA_MULTIPATH, nh1 + nh2),
    )

    # Build RTM_NEWNEIGH: AF_INET NUD_INCOMPLETE + AF_BRIDGE VXLAN FDB
    neigh_pending = _nlmsg(
        RTM_NEWNEIGH,
        struct.pack(NDMSG_HDR_FMT, socket.AF_INET, 2, NUD_INCOMPLETE, 0, 0)
        + _rta(NDA_DST, socket.inet_pton(socket.AF_INET, "172.16.0.1")),
    )
    fdb_entry = _nlmsg(
        RTM_NEWNEIGH,
        struct.pack(NDMSG_HDR_FMT, AF_BRIDGE, 11, NUD_REACHABLE, 0, 0)
        + _rta(NDA_LLADDR, bytes.fromhex("001122334466"))
        + _rta(NDA_DST, socket.inet_pton(socket.AF_INET, "10.255.0.2"))
        + _rta(NDA_VNI, struct.pack("=I", 10010)),
    )

    collector = RTNLCollector(rcvbuf_bytes=65536)
    evts, _ = parse_nlmsg_stream(link_vrf + link_vxlan + rt_msg + neigh_pending + fdb_entry)
    for e in evts:
        collector.apply_event(e)

    c_rt = collector.get_canonical_route("Vrf_T1", "10.90.1.0/24", vni=10099)
    assert c_rt is not None
    assert len(c_rt.nh_multiset) == 2
    assert c_rt.pending_neigh is True

    c_fdb = collector.get_canonical_fdb("Vrf_T1", 10010, "00:11:22:33:44:66")
    assert c_fdb is not None
    assert c_fdb.encap_vtep == "10.255.0.2"

    # Verify explicit ENOBUFS recovery triggers NLM_F_DUMP resync
    collector.handle_enobufs()
    assert collector.enobufs_count == 1
    assert collector.resync_count == 1
    assert collector.last_enobufs_ns > 0
    assert any(e.event_type == "RTNL_ENOBUFS" for e in collector.audit_log)
    assert any(e.event_type == "RTNL_DUMP_RESYNC" for e in collector.audit_log)


def test_rtnl_live_socket_dump_resync_on_host():
    collector = RTNLCollector(rcvbuf_bytes=512 * 1024)
    collector.open()
    try:
        count = collector.dump_resync()
        assert count > 0
        assert len(collector.ifindex_to_name) >= 1
        assert len(collector.routes) >= 1
    finally:
        collector.close()


# ---------------------------------------------------------------------------
# 7. SONiC Lua Safety Audit + Merkle Incremental Diff & Bandwidth (< 20 KB/s)
# ---------------------------------------------------------------------------

def test_sonic_lua_static_guarantees_and_4_prefix_subscription():
    lua_src = DEFAULT_LUA_PATH.read_text(encoding="utf-8")
    # MUST NEVER contain Redis KEYS or SCAN calls
    assert not re.search(r'redis\.call\s*\(\s*["\'](KEYS|SCAN)["\']', lua_src, re.IGNORECASE)
    # Hard <= 8 HGETALL cap present
    assert "if MAX_OPS > 8 then" in lua_src
    assert 'redis.call("HGETALL"' in lua_src

    # Verify strict 4-prefix ASIC_DB subscription
    assert len(ALLOWED_ASIC_PREFIXES) == 4
    for ch in ALLOWED_ASIC_PREFIXES:
        assert ch.startswith("__keyspace@1__:ASIC_STATE:SAI_OBJECT_TYPE_")
        assert "COUNTERS" not in ch

    # Verify SAI 4-hop canonicalization strips 64-bit OIDs cleanly
    rkey = 'ASIC_STATE:SAI_OBJECT_TYPE_ROUTE_ENTRY:{"dest":"10.20.0.0/24","switch_id":"oid:0x2100","vr":"oid:0x30001"}'
    c1 = canonicalize_sai_chain(
        redis_key=rkey,
        entry_kind="ROUTE_ENTRY",
        entry_attrs={"SAI_ROUTE_ENTRY_ATTR_NEXT_HOP_ID": "oid:0x50001"},
        nh_entries=[
            ("oid:0x40001", {"SAI_NEXT_HOP_ATTR_TYPE": "SAI_NEXT_HOP_TYPE_TUNNEL_ENCAP", "SAI_NEXT_HOP_ATTR_IP": "10.255.0.2", "SAI_NEXT_HOP_ATTR_TUNNEL_ID": "oid:0x2a001", "SAI_NEXT_HOP_ATTR_TUNNEL_MAC": "aa:bb:cc:dd:ee:02"}),
        ],
        tunnel_entries={"oid:0x2a001": {"SAI_TUNNEL_ATTR_VXLAN_VNI": "10099"}},
        vr_oid_to_vrf={"oid:0x30001": "Vrf_T1"},
        rif_oid_to_ifname={},
        vni_map={},
    )
    c2 = canonicalize_sai_chain(
        redis_key='ASIC_STATE:SAI_OBJECT_TYPE_ROUTE_ENTRY:{"dest":"10.20.0.0/24","switch_id":"oid:0x2100","vr":"oid:0x39999"}',
        entry_kind="ROUTE_ENTRY",
        entry_attrs={"SAI_ROUTE_ENTRY_ATTR_NEXT_HOP_ID": "oid:0x59999"},
        nh_entries=[
            ("oid:0x49999", {"SAI_NEXT_HOP_ATTR_TYPE": "SAI_NEXT_HOP_TYPE_TUNNEL_ENCAP", "SAI_NEXT_HOP_ATTR_IP": "10.255.0.2", "SAI_NEXT_HOP_ATTR_TUNNEL_ID": "oid:0x2a999", "SAI_NEXT_HOP_ATTR_TUNNEL_MAC": "aa:bb:cc:dd:ee:02"}),
        ],
        tunnel_entries={"oid:0x2a999": {"SAI_TUNNEL_ATTR_VXLAN_VNI": "10099"}},
        vr_oid_to_vrf={"oid:0x39999": "Vrf_T1"},
        rif_oid_to_ifname={},
        vni_map={},
    )
    assert c1 is not None and c1 == c2


def test_merkle_tree_incremental_diff_and_bandwidth_budget():
    reconciler = MerkleTreeReconciler(interval_sec=5.0, bucket_size=16)
    ctrl = [
        CanonicalTuple.create("Vrf_T1", 10099, f"10.{i // 256}.{i % 256}.0/24", [("172.16.0.1", "eth1")], "10.255.0.2", "aa:bb:cc:dd:ee:02")
        for i in range(1000)
    ]
    dp = list(ctrl)

    # Identical state: 1 root exchange, tiny bandwidth
    reps_ok, bps_ok = reconciler.reconcile_all(ctrl, dp)
    assert len(reps_ok) == 1 and reps_ok[0].root_matched is True
    assert bps_ok < 100.0  # < 100 B/s when clean

    # Corrupt 2 routes silently (missed Pub/Sub events)
    dp[42] = CanonicalTuple.create("Vrf_T1", 10099, ctrl[42].key, [("172.16.0.9", "eth9")], "10.255.0.9", "de:ad:be:ef:00:09")
    dp.pop(777)

    reps_diff, bps_diff = reconciler.reconcile_all(ctrl, dp)
    assert reps_diff[0].root_matched is False
    assert ctrl[42].key in reps_diff[0].mismatched_keys
    assert ctrl[777].key in reps_diff[0].mismatched_keys
    assert bps_diff < 20 * 1024  # Strictly < 20 KB/s/switch


# ---------------------------------------------------------------------------
# 8. eBPF Binary Build & Zero-Hot-Path Symbol Verification
# ---------------------------------------------------------------------------

def test_ebpf_binary_has_zero_hot_path_hooks():
    ebpf_dir = LAB_ROOT / "src" / "ebpf"
    bpf_obj = ebpf_dir / "dpg_probes.bpf.o"
    loader_bin = ebpf_dir / "dpg_ebpf_loader"

    assert bpf_obj.exists(), f"Missing compiled eBPF object: {bpf_obj}"
    assert loader_bin.exists(), f"Missing compiled eBPF loader: {loader_bin}"

    # Inspect ELF sections and symbols with llvm-objdump (or readelf/nm fallback)
    tool = "llvm-objdump" if subprocess.run(["which", "llvm-objdump"], capture_output=True).returncode == 0 else "readelf"
    cmd = ["llvm-objdump", "-h", "-t", str(bpf_obj)] if tool == "llvm-objdump" else ["readelf", "-S", "-s", str(bpf_obj)]
    out = subprocess.check_output(cmd, text=True)

    # Strictly forbidden hot-path symbols MUST NOT appear
    for forbidden in ("vxlan_xmit", "fib_table_lookup", "ip_rcv", "dev_queue_xmit"):
        assert forbidden not in out, f"Forbidden hot-path hook {forbidden} found in {bpf_obj}!"

    # Required control-path & error-path sections MUST appear
    for required in (
        "fexit/fib_table_insert",
        "fexit/fib_table_delete",
        "fexit/rtnl_fdb_add",
        "fexit/rtnl_fdb_del",
        "fexit/neigh_update",
        "tp_btf/kfree_skb",
    ):
        assert required in out, f"Missing required control/error-path section {required} in {bpf_obj}"
