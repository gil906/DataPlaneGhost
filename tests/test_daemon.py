"""Unit tests for the integrated daemon (lab_v5). Run: .venv/bin/python -m pytest tests -q
The kernel-reader test needs root (creates a temporary network namespace)."""
import os
import socket
import struct
import subprocess
import time
import uuid

import pytest

from src.daemon import asic, bmp, control
from src.daemon.engine import Engine

ROUTE = ("route", "Vrf_T1", "10.201.2.0/24")
A = frozenset({("vxlan", "10.255.0.12", "aa", 5001)})
B = frozenset({("vxlan", "10.255.0.13", "bb", 5001)})
AV, BV = next(iter(A)), next(iter(B))


def alerts(events):
    return [(e["kind"], e["reason"]) for e in events]


def engine(**kw):
    return Engine(window=1.0, debounce=0.5, t_empty=3.0, **kw)


# -- decision logic ------------------------------------------------------
def test_persistent_mismatch_alerts_only_after_debounce_then_clears():
    e = engine()
    assert e.step({ROUTE: A}, {ROUTE: AV}, 0.0) == []
    assert e.step({ROUTE: A}, {ROUTE: BV}, 10.0) == []
    assert e.next_deadline(10.0) == pytest.approx(10.5)
    assert alerts(e.step({ROUTE: A}, {ROUTE: BV}, 10.5)) == [("ALERT", "wrong_value")]
    assert e.step({ROUTE: A}, {ROUTE: BV}, 11.0) == []  # one alert per episode
    assert alerts(e.step({ROUTE: A}, {ROUTE: AV}, 12.0)) == [("CLEAR", "")]


def test_history_tolerates_dataplane_lag_within_window_but_ablation_does_not():
    full, ablated = engine(), engine(history=False)
    for e in (full, ablated):
        e.step({ROUTE: A}, {ROUTE: AV}, 0.0)
        e.step({ROUTE: B}, {ROUTE: AV}, 10.0)  # control moved, FIB still old
    assert full.step({ROUTE: B}, {ROUTE: AV}, 10.7) == []
    assert alerts(ablated.step({ROUTE: B}, {ROUTE: AV}, 10.7)) == [("ALERT", "wrong_value")]
    assert full.step({ROUTE: B}, {ROUTE: AV}, 11.0) == []  # H expires at 11.0, debounce starts
    assert alerts(full.step({ROUTE: B}, {ROUTE: AV}, 11.6)) == [("ALERT", "wrong_value")]


def test_missing_and_orphan_reasons():
    e = engine()
    e.step({ROUTE: A}, {}, 0.0)
    assert e.next_deadline(0.0) == pytest.approx(1.0)  # absent admissible until W
    assert e.step({ROUTE: A}, {}, 1.0) == []
    assert alerts(e.step({ROUTE: A}, {}, 1.5)) == [("ALERT", "missing")]
    e2 = engine()
    e2.step({}, {ROUTE: AV}, 0.0)
    assert alerts(e2.step({}, {ROUTE: AV}, 1.6)) == [("ALERT", "orphan")]


def test_liveness_fires_for_permanently_missing_entry_under_flapping():
    full, no_live = engine(), engine(liveness=False)
    out_full, out_nl = [], []
    t = 0.0
    while t < 6.0:  # control flaps every 200 ms; data plane never installs
        exp = {ROUTE: A} if int(t * 5) % 2 == 0 else {}
        out_full += full.step(exp, {}, t)
        out_nl += no_live.step(exp, {}, t)
        t = round(t + 0.1, 3)
    assert ("ALERT", "liveness_empty") in alerts(out_full)
    assert alerts(out_nl) == []


def test_liveness_not_fired_for_real_long_withdrawal():
    e = engine()
    e.step({ROUTE: A}, {ROUTE: AV}, 0.0)
    out = []
    for t in (1.0, 2.0, 3.0, 4.0, 5.0, 6.0):
        out += e.step({}, {}, t)
    assert out == []


# -- control-plane derivation --------------------------------------------
def _evpn_doc():
    def route(rtype, nh, vni, ecom, **extra):
        return dict(routeType=rtype, ethTag=0, paths=[[{"bestpath": {"overall": True}, "vni": vni,
                    "extendedCommunity": {"string": ecom}, "nexthops": [{"ip": nh, "used": True}]}]], **extra)

    return {"numPrefix": 3, "10.255.0.12:3": {"rd": "x",
            "a": route(5, "10.255.0.12", "5001", "RT:65102:5001 Rmac:02:00:00:00:00:12", ip="10.201.2.0", ipLen=24),
            "b": route(2, "10.255.0.12", "1001/5001", "RT:65102:1001 RT:65102:5001 Rmac:02:00:00:00:00:12",
                       mac="02:AA:00:00:00:02", ip="10.101.0.12"),
            "c": route(3, "10.255.0.12", "", "RT:65102:1001", ip="10.255.0.12")},
            "10.255.0.11:2": {"a": route(5, "10.255.0.11", "5001", "RT:65101:5001 Rmac:02:00:00:00:00:11",
                                         ip="10.101.0.0", ipLen=24)},
            "10.255.0.12:2": {"a": route(5, "10.255.0.12", "5001", "RT:65102:5001 Rmac:02:00:00:00:00:12",
                                         ip="10.101.0.0", ipLen=24)}}


def test_derive_expected_types_2_3_5_underlay_and_local_precedence():
    underlay = control.underlay_from_json({"routes": {"10.255.0.12/32": [
        {"valid": True, "bestpath": True, "nexthops": [{"ip": "10.0.1.0"}]},
        {"valid": True, "multipath": True, "nexthops": [{"ip": "10.0.2.0"}]},
        {"valid": True, "nexthops": [{"ip": "10.0.3.0"}]}]}})
    state = control.ControlState(control.evpn_from_json(_evpn_doc()), underlay)
    cfg = control.LocalConfig("10.255.0.11", {5001: "Vrf_T1"}, {1001})
    known = set()
    exp = control.derive_expected(state, cfg, known)
    assert exp[("route", "Vrf_T1", "10.201.2.0/24")] == {("vxlan", "10.255.0.12", "02:00:00:00:00:12", 5001)}
    assert ("route", "Vrf_T1", "10.101.0.0/24") not in exp  # locally originated wins
    assert exp[("route", "Vrf_T1", "10.101.0.12/32")]
    assert exp[("fdb", 1001, "02:aa:00:00:00:02")] == {("vtep", "10.255.0.12")}
    assert exp[("neigh", 1001, "10.101.0.12")] == {("mac", "02:aa:00:00:00:02")}
    assert exp[("flood", 1001, "10.255.0.12")] == {("present",)}
    assert exp[("underlay", "10.255.0.12")] == {("ecmp", ("10.0.1.0", "10.0.2.0"))}
    # after EVPN withdrawal the underlay route to a known VTEP is still expected
    empty = control.ControlState({}, underlay)
    assert ("underlay", "10.255.0.12") in control.derive_expected(empty, cfg, known)


# -- BMP framing/parsing (used for triggers and the reliability study) ----
def _bmp_route_monitoring(peer_type, flags, pdu):
    per_peer = struct.pack("!BB8s16sIIII", peer_type, flags, b"\0" * 8,
                           b"\0" * 12 + socket.inet_aton("10.0.1.0"), 65000, 0, 0, 0)
    body = per_peer + pdu
    return struct.pack("!BIB", 3, 6 + len(body), 0) + body


def _update(attrs):
    body = struct.pack("!H", 0) + struct.pack("!H", len(attrs)) + attrs
    return b"\xff" * 16 + struct.pack("!HB", 19 + len(body), 2) + body


def test_bmp_parses_evpn_type5_withdraw_split_across_reads():
    nlri = (struct.pack("!BB", 5, 34) + struct.pack("!H4sH", 1, socket.inet_aton("10.255.0.12"), 3)
            + b"\0" * 10 + struct.pack("!I", 0) + bytes([24]) + socket.inet_aton("10.201.2.0")
            + b"\0" * 4 + (5001).to_bytes(3, "big"))
    mp = struct.pack("!HB", 25, 70) + nlri
    attr = struct.pack("!BBH", 0x90, 15, len(mp)) + mp
    msg = _bmp_route_monitoring(3, 0, _update(attr))
    stream = bmp.BMPStream()
    assert stream.feed(msg[:10]) == []
    (delta,) = stream.feed(msg[10:])
    assert delta.withdraw and delta.peer_type == bmp.PEER_LOC_RIB
    assert delta.evpn == bmp.EvpnKey("10.255.0.12:3", 5, 0, ip="10.201.2.0", plen=24)


# -- ASIC_DB mapping -------------------------------------------------------
def test_map_asic_route_fdb_flood_and_underlay():
    snap = {t: {} for t in asic.TYPES}
    snap["TUNNEL_MAP_ENTRY"] = {
        "m1": {"SAI_TUNNEL_MAP_ENTRY_ATTR_TUNNEL_MAP_TYPE": "SAI_TUNNEL_MAP_TYPE_VNI_TO_VIRTUAL_ROUTER_ID",
               "SAI_TUNNEL_MAP_ENTRY_ATTR_VIRTUAL_ROUTER_ID_VALUE": "vr1",
               "SAI_TUNNEL_MAP_ENTRY_ATTR_VNI_ID_KEY": "5001"},
        "m2": {"SAI_TUNNEL_MAP_ENTRY_ATTR_TUNNEL_MAP_TYPE": "SAI_TUNNEL_MAP_TYPE_VNI_TO_VLAN_ID",
               "SAI_TUNNEL_MAP_ENTRY_ATTR_VLAN_ID_VALUE": "101",
               "SAI_TUNNEL_MAP_ENTRY_ATTR_VNI_ID_KEY": "1001"}}
    snap["VLAN"] = {"oid:v101": {"SAI_VLAN_ATTR_VLAN_ID": "101"}}
    snap["NEXT_HOP"] = {
        "t": {"SAI_NEXT_HOP_ATTR_TYPE": "SAI_NEXT_HOP_TYPE_TUNNEL_ENCAP", "SAI_NEXT_HOP_ATTR_IP": "10.255.0.12",
              "SAI_NEXT_HOP_ATTR_TUNNEL_MAC": "02:00:00:00:00:12", "SAI_NEXT_HOP_ATTR_TUNNEL_VNI": "5001"},
        "u1": {"SAI_NEXT_HOP_ATTR_IP": "10.0.1.8"}, "u2": {"SAI_NEXT_HOP_ATTR_IP": "10.0.2.8"}}
    snap["NEXT_HOP_GROUP_MEMBER"] = {
        i: {"SAI_NEXT_HOP_GROUP_MEMBER_ATTR_NEXT_HOP_GROUP_ID": "g", "SAI_NEXT_HOP_GROUP_MEMBER_ATTR_NEXT_HOP_ID": i}
        for i in ("u1", "u2")}
    snap["ROUTE_ENTRY"] = {
        '{"dest":"10.201.2.0/24","vr":"vr1"}': {"SAI_ROUTE_ENTRY_ATTR_NEXT_HOP_ID": "t"},
        '{"dest":"10.255.0.12/32","vr":"vr0"}': {"SAI_ROUTE_ENTRY_ATTR_NEXT_HOP_ID": "g"}}
    snap["FDB_ENTRY"] = {'{"bvid":"oid:v101","mac":"02:AA:00:00:00:02"}':
                         {"SAI_FDB_ENTRY_ATTR_ENDPOINT_IP": "10.255.0.12"}}
    snap["BRIDGE_PORT"] = {"bp": {"SAI_BRIDGE_PORT_ATTR_TYPE": "SAI_BRIDGE_PORT_TYPE_TUNNEL",
                                  "SAI_BRIDGE_PORT_ATTR_TUNNEL_ID": "tun"}}
    snap["TUNNEL"] = {"tun": {"SAI_TUNNEL_ATTR_ENCAP_DST_IP": "10.255.0.12"}}
    snap["VLAN_MEMBER"] = {"vm": {"SAI_VLAN_MEMBER_ATTR_BRIDGE_PORT_ID": "bp",
                                  "SAI_VLAN_MEMBER_ATTR_VLAN_ID": "oid:v101"}}
    cfg = control.LocalConfig("10.255.0.15", {5001: "Vrf_T1"}, {1001})
    obs = asic.map_asic(snap, cfg, {"10.255.0.12"}, set())
    assert obs == {
        ("route", "Vrf_T1", "10.201.2.0/24"): ("vxlan", "10.255.0.12", "02:00:00:00:00:12", 5001),
        ("underlay", "10.255.0.12"): ("ecmp", ("10.0.1.8", "10.0.2.8")),
        ("fdb", 1001, "02:aa:00:00:00:02"): ("vtep", "10.255.0.12"),
        ("flood", 1001, "10.255.0.12"): ("present",)}


# -- kernel reader (real netns) ---------------------------------------------
@pytest.mark.skipif(os.geteuid() != 0, reason="needs root for netns")
def test_kernel_observer_composes_vxlan_forwarding_and_detects_blackhole():
    from src.daemon.kernel import KernelObserver

    ns = f"dpgtest{uuid.uuid4().hex[:6]}"
    subprocess.run(["ip", "netns", "add", ns], check=True)
    holder = None
    try:
        script = """
ip link add Vrf_T1 type vrf table 1001 && ip link set Vrf_T1 up
ip link add br4001 type bridge && ip link set br4001 master Vrf_T1 up
ip link add vxlan5001 type vxlan id 5001 dstport 4789 local 127.0.0.2 nolearning
ip link set vxlan5001 master br4001 up
ip route add 10.201.2.0/24 vrf Vrf_T1 via 10.255.0.12 dev br4001 onlink proto bgp metric 20
ip neigh add 10.255.0.12 lladdr 02:00:00:00:00:12 dev br4001 nud noarp extern_learn
bridge fdb add 02:00:00:00:00:12 dev vxlan5001 dst 10.255.0.12 self extern_learn
"""
        subprocess.run(["ip", "netns", "exec", ns, "sh", "-ec", script], check=True)
        holder = subprocess.Popen(["ip", "netns", "exec", ns, "sleep", "30"])
        time.sleep(0.2)
        obs = KernelObserver(holder.pid)
        cfg = control.LocalConfig("127.0.0.2", {5001: "Vrf_T1"}, set())
        key = ("route", "Vrf_T1", "10.201.2.0/24")
        state = obs.read(cfg, set(), {key})
        assert state[key] == ("vxlan", "10.255.0.12", "02:00:00:00:00:12", 5001)
        assert state[("rmac", 5001, "10.255.0.12")] == ("mac", "02:00:00:00:00:12")
        subprocess.run(["ip", "netns", "exec", ns, "ip", "route", "add", "blackhole", "10.201.2.0/24",
                        "vrf", "Vrf_T1", "metric", "1"], check=True)
        assert obs.read(cfg, set(), {key})[key] == ("drop",)
        assert obs.drain() > 0
        obs.close()
    finally:
        if holder:
            holder.kill()
            holder.wait()
        subprocess.run(["ip", "netns", "del", ns], check=False)
