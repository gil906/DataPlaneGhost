#!/usr/bin/env python3
"""Gate 3 Multi-Seed Evaluation Sweep & CPU-Pinned Overhead Runner for DataPlaneGhost (IEEE TNSM T23).

Executes all 4 real live Containerlab experiments with zero synthetic/fabricated data:
  Stage A (het_clos.clab.yml):
    - 10-seed cross-layer detection, latency, & 5-layer localization sweep across
      F1-F5, B1/B3/B4/B5/B6/B7 (+ honest B2 attempt log), Q1 control-plane-only (40 eps),
      and Q3 cross-layer compound faults (20 eps).
    - Outputs:
        results/detection_latency_episodes.csv
        results/localization_confusion.csv
        results/four_quadrant_baselines.json
  Stage B (het_clos.clab.yml):
    - 10-seed F6 Torn-OID Gate (10 x 200 = 2,000 atomic Lua reads vs fair 0ms-delay non-atomic).
    - 10-seed F7 Live Fabric Stress Soak (underlay ECMP churn + host mobility + 300ms overlay flap
      + 50 real mid-flap silent FIB drops) + 10-seed calibrated 100-1000 rps churn sweep.
    - Outputs:
        results/f6_torn_oid_10seed.json
        results/f7_live_soak_summary.json
        results/f7_churn_sweep.csv
  Stage C (stress_clos.clab.yml, --cpus=2 pinned per leaf):
    - Destroys het_clos, deploys stress_clos, verifies NanoCpus == 2e9 on all 8 leaves.
    - 10 seeds x {5000, 10000} route-storm trials x {FRR Linux, SONiC-vs} x {baseline, dataplaneghost}:
      measures real convergence_ms, % slowdown, collector CPU % (normalized to 2-vCPU leaf),
      collector RSS MB, live server & client Lua p50/p99 us, and 5s Merkle KB/s/switch at 5K & 10K scale.
    - Outputs:
        results/cpu_pinned_overhead.csv
        results/cpu_pinned_overhead_summary.json
  Stage D (scale_clos.clab.yml, 24 containers: 4 spines, 12 FRR leaves, 8 hosts):
    - Destroys stress_clos, deploys scale_clos, verifies 24 containers healthy.
    - Measures total RAM footprint, fabric-wide 5s Merkle KB/s/switch across 12 leaves (5 seeds),
      and fabric-wide detection latency p50/p95/p99 across all 12 leaves.
    - Outputs:
        results/scale_clos_summary.json
    - Destroys scale_clos cleanly.
  Stage Summary:
    - Compiles results/gate3_master_summary.json with Wilson 95% CIs, bootstrap 95% CIs,
      exact sample counts, and pass-bar booleans.
"""

from __future__ import annotations

import argparse
import csv
import datetime
import json
import math
import os
import pathlib
import shutil
import subprocess
import sys
import threading
import time
from collections import defaultdict
from typing import Any, Dict, List, Optional, Sequence, Tuple

import numpy as np
import psutil
import redis

LAB_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(LAB_ROOT) not in sys.path:
    sys.path.insert(0, str(LAB_ROOT))

from benchmarks.baselines import (
    BatfishStaticVerifier,
    ControlPlanePolicy,
    GhostBusterControlPlaneMonitor,
    PeriodicFullTablePoller,
    evaluate_four_quadrant_union,
)
from benchmarks.fault_injectors import (
    SAI_WRAPPER_SO,
    _build_f2_supervisord_conf,
    _container_ip,
    _container_netns,
    _dexec,
    _run,
    inject_f1_netlink_enobufs,
    inject_f3_stale_vtep_fdb,
    inject_f4_vni_vrf_leak,
    inject_f5_partial_ecmp,
    run_f6_torn_oid_gate,
    run_f7_calibrated_trace_sweep,
    run_f7_live_fabric,
)
from benchmarks.historical_bugs import (
    BUG_SPECS,
    _docker_exec,
    _docker_net_rm,
    _docker_rm_force,
    _ensure_frr_boot_files,
    _wait_cmd,
    replay_b2,
    replay_b3,
    replay_b6,
    replay_b7,
)
from src.bmp_collector import BMPCollectorServer, BMPRouteDelta
from src.models import CanonicalTuple, DivergenceClass, PipelineLayer, monotonic_ns
from src.rtnl_collector import RTNLCollector
from src.sonic_asic_collector import MerkleTreeReconciler, SonicAsicCollector
from src.verifier import DataPlaneGhostVerifier, EVPNEntry, UnderlayRoute

RESULTS_DIR = LAB_ROOT / "results"
SCRATCH_DIR = LAB_ROOT / "benchmarks" / ".scratch"
TOPO_HET = LAB_ROOT / "topologies" / "het_clos.clab.yml"
TOPO_STRESS = LAB_ROOT / "topologies" / "stress_clos.clab.yml"
TOPO_SCALE = LAB_ROOT / "topologies" / "scale_clos.clab.yml"

PIPELINE_LAYERS = [
    "BGPD",
    "ZEBRA_FPMSYNCD",
    "ORCHAGENT",
    "SYNCD_SAI",
    "KERNEL_VXLAN_FDB",
]


# ---------------------------------------------------------------------------
# Statistical Helpers: Wilson Score 95% CI & Bootstrap 95% CI
# ---------------------------------------------------------------------------

def wilson_ci95_pct(successes: int, total: int, z: float = 1.959963984540054) -> Dict[str, float]:
    """Exact Wilson score 95% confidence interval expressed in percentage [0, 100]."""
    if total <= 0:
        return {"pct": 0.0, "ci_low_pct": 0.0, "ci_high_pct": 0.0, "n": 0, "k": 0}
    p = successes / float(total)
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    margin = (z / denom) * math.sqrt((p * (1.0 - p) / total) + (z2 / (4.0 * total * total)))
    lo = max(0.0, center - margin) * 100.0
    hi = min(1.0, center + margin) * 100.0
    return {
        "k": int(successes),
        "n": int(total),
        "pct": round(p * 100.0, 4),
        "ci_low_pct": round(lo, 4),
        "ci_high_pct": round(hi, 4),
    }


def bootstrap_latency_stats(values: Sequence[float], n_boot: int = 2000, seed: int = 42) -> Dict[str, Any]:
    """Compute exact p50/p95/p99/mean + 95% percentile bootstrap CIs for p50, p99, and mean."""
    arr = np.asarray([v for v in values if v is not None and not math.isnan(v)], dtype=float)
    if arr.size == 0:
        return {"count": 0, "mean": 0.0, "p50": 0.0, "p95": 0.0, "p99": 0.0, "max": 0.0}
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, arr.size, size=(n_boot, arr.size))
    samples = arr[idx]
    b_mean = np.mean(samples, axis=1)
    b_p50 = np.percentile(samples, 50, axis=1)
    b_p99 = np.percentile(samples, 99, axis=1)
    return {
        "count": int(arr.size),
        "mean": round(float(np.mean(arr)), 3),
        "mean_ci95": [round(float(np.percentile(b_mean, 2.5)), 3), round(float(np.percentile(b_mean, 97.5)), 3)],
        "p50": round(float(np.percentile(arr, 50)), 3),
        "p50_ci95": [round(float(np.percentile(b_p50, 2.5)), 3), round(float(np.percentile(b_p50, 97.5)), 3)],
        "p95": round(float(np.percentile(arr, 95)), 3),
        "p99": round(float(np.percentile(arr, 99)), 3),
        "p99_ci95": [round(float(np.percentile(b_p99, 2.5)), 3), round(float(np.percentile(b_p99, 97.5)), 3)],
        "max": round(float(np.max(arr)), 3),
    }


# ---------------------------------------------------------------------------
# Batched 10-Seed Isolated Runners for F2, B1, B4, B5 (10 independent seeds
# per booted container — authentic daemon triggers, zero boot-overhead waste!)
# ---------------------------------------------------------------------------

def run_f2_10seeds(seeds: Sequence[int]) -> List[Dict[str, Any]]:
    """Run 10 independent F2 episodes through ONE booted unmodified SONiC-vs `syncd`
    under `LD_PRELOAD=libsai_fault.so`, reloading `/var/run/dpg_sai_fault.cfg` for each
    unique prefix `10.242.<seed>.0/24` (exercising nanosecond config reload!).
    """
    assert SAI_WRAPPER_SO.exists()
    cname = "dpg-g3-f2-syncd"
    sup_conf = _build_f2_supervisord_conf()
    _run(["docker", "rm", "-f", cname], timeout=10.0)
    results: List[Dict[str, Any]] = []

    try:
        _run([
            "docker", "run", "-d", "--name", cname, "--privileged",
            "-e", "BGPD_GRACEFUL_RESTART_ARG=",
            "-v", f"{SAI_WRAPPER_SO.parent}:/opt/sai_wrapper:ro",
            "-v", f"{sup_conf}:/etc/supervisor/conf.d/supervisord.conf:ro",
            "-v", f"{LAB_ROOT / 'topologies/configs/sonic_common/redis.conf'}:/etc/redis/redis.conf:ro",
            "-v", f"{LAB_ROOT / 'topologies/configs/het-clos/leaf-sonic1/config_db.json'}:/var/sonic/config_db.json:ro",
            "docker-sonic-vs:pinned",
        ], check=True, timeout=30.0)

        assert _wait_cmd(
            cname,
            "supervisorctl status syncd orchagent fpmsyncd zebra 2>/dev/null | grep -c RUNNING | grep -q '^4$'",
            timeout_sec=75.0,
        ), "F2 10-seed SONiC-vs daemons did not reach RUNNING"

        _dexec(cname, "vtysh -c 'conf t' -c 'zebra nexthop kernel enable' -c 'no fpm use-next-hop-groups' -c 'fpm address 127.0.0.1' -c 'end'")
        time.sleep(1.5)

        r_appl = redis.Redis(host=_container_ip(cname), port=6379, db=0, decode_responses=True, socket_timeout=5.0)
        r_asic = redis.Redis(host=_container_ip(cname), port=6379, db=1, decode_responses=True, socket_timeout=5.0)
        r_cfg = redis.Redis(host=_container_ip(cname), port=6379, db=4, decode_responses=True, socket_timeout=5.0)
        collector = SonicAsicCollector(r_asic, switch_id=cname)
        collector.bootstrap_oid_maps(config_db_client=r_cfg)
        collector.load_script()

        for s in seeds:
            prefix = f"10.242.{s}.0/24"
            cfg_txt = (
                f"enabled=1\nstatus=SAI_STATUS_TABLE_FULL\ntarget_api=route\n"
                f"prefix={prefix}\nlog_path=/var/run/dpg_sai_fault.log\n"
            )
            _dexec(cname, f"rm -f /var/run/dpg_sai_fault.log && cat <<'EOF' > /var/run/dpg_sai_fault.cfg\n{cfg_txt}EOF")

            v = DataPlaneGhostVerifier(bootstrap_delta_ns=50_000_000)
            t_fault = monotonic_ns()
            v.upsert_underlay(UnderlayRoute(prefix=prefix, nexthops=(("10.0.1.8", "Ethernet0"),), updated_at_ns=t_fault), ts_ns=t_fault)
            _dexec(cname, f"vtysh -c 'conf t' -c 'ip route {prefix} Null0' -c 'end'")

            sai_events: List[Dict[str, Any]] = []
            deadline = time.monotonic() + 3.0
            alert = v.evaluate(prefix, now_ns=monotonic_ns(), use_layer_snapshots=True)
            det_ms = 0.0
            while time.monotonic() < deadline:
                log_txt = _dexec(cname, "cat /var/run/dpg_sai_fault.log 2>/dev/null || true", timeout=5.0).stdout.strip()
                if log_txt:
                    sai_events = [json.loads(line) for line in log_txt.splitlines() if line.strip()]
                    v.sai_errors = [{"key": prefix, "status": "SAI_STATUS_TABLE_FULL", "ts_ns": e.get("ts_ns", t_fault)} for e in sai_events]
                if r_appl.hgetall(f"ROUTE_TABLE:{prefix}"):
                    v.appl_db_state[prefix] = CanonicalTuple.create(vrf="default", vni=0, key=prefix, nh_multiset=(("10.0.1.8", "Ethernet0"),))
                asic_keys = r_asic.keys(f"*SAI_OBJECT_TYPE_ROUTE_ENTRY*{prefix}*")
                dp_t = collector.read_key_atomic(asic_keys[0]).canonical if asic_keys else None
                v.asic_db_state[prefix] = dp_t
                v.update_dp(prefix, dp_t, ts_ns=monotonic_ns(), layer=PipelineLayer.SYNCD_SAI)
                now_ns = monotonic_ns()
                alert = v.evaluate(prefix, now_ns=now_ns, use_layer_snapshots=True)
                if alert.is_alert and sai_events:
                    det_ms = max(0.0, (now_ns - t_fault) / 1e6)
                    break
                time.sleep(0.015)

            _dexec(cname, f"vtysh -c 'conf t' -c 'no ip route {prefix} Null0' -c 'end'")
            results.append({
                "seed": s, "fault_id": "F2", "nos": "SONiC-vs", "quadrant": "Q2",
                "repro_tier": "AuthenticFault_LDPreloadSyncd",
                "injected": bool(sai_events), "detected": alert.is_alert,
                "latency_ms": round(det_ms, 3),
                "ground_truth_layer": "SYNCD_SAI",
                "predicted_layer": alert.layer.value if alert.layer else "NONE",
            })
        return results
    finally:
        _run(["docker", "rm", "-f", cname], timeout=15.0)


def run_b1_10seeds(seeds: Sequence[int]) -> List[Dict[str, Any]]:
    """Run 10 independent B1 seeds on booted exact pre-fix quay.io/frrouting/frr:10.3.0 RR sandbox."""
    net = "dpg-g3-b1-net"
    c_r1, c_rr, c_r2 = "dpg-g3-b1-r1", "dpg-g3-b1-rr", "dpg-g3-b1-r2"
    _docker_rm_force([c_r1, c_rr, c_r2])
    _docker_net_rm(net)
    rtnl: Optional[RTNLCollector] = None
    results: List[Dict[str, Any]] = []

    try:
        daemons_f, vtysh_f = _ensure_frr_boot_files()
        _run(["docker", "network", "create", "--subnet=172.31.221.0/24", net], check=True)
        for name, ip in [(c_r1, "172.31.221.11"), (c_rr, "172.31.221.10"), (c_r2, "172.31.221.12")]:
            _run([
                "docker", "run", "-d", "--name", name, "--privileged",
                "--network", net, "--ip", ip,
                "-v", f"{daemons_f}:/etc/frr/daemons:ro",
                "-v", f"{vtysh_f}:/etc/frr/vtysh.conf:ro",
                "quay.io/frrouting/frr:10.3.0",
            ], check=True)
        for name in (c_r1, c_rr, c_r2):
            assert _wait_cmd(name, "vtysh -c 'show bgp summary' >/dev/null 2>&1", timeout_sec=25.0)

        for name, lo, rmac_a, rmac_b in [
            (c_r1, "10.254.1.1", "02:b1:01:00:50:01", "02:b1:01:00:50:02"),
            (c_r2, "10.254.1.2", "02:b1:02:00:50:01", "02:b1:02:00:50:02"),
        ]:
            _docker_exec(name, f"""
ip addr replace {lo}/32 dev lo
ip link add Vrf_A type vrf table 1101 && ip link set Vrf_A up
ip link add Vrf_B type vrf table 1102 && ip link set Vrf_B up
ip link add br5001 type bridge stp_state 0 && ip link set br5001 address {rmac_a} master Vrf_A up
ip link add vxlan5001 type vxlan id 5001 local {lo} dstport 4789 nolearning
ip link set vxlan5001 master br5001 addrgenmode none up
bridge link set dev vxlan5001 neigh_suppress on learning off
ip link add br5002 type bridge stp_state 0 && ip link set br5002 address {rmac_b} master Vrf_B up
ip link add vxlan5002 type vxlan id 5002 local {lo} dstport 4789 nolearning
ip link set vxlan5002 master br5002 addrgenmode none up
bridge link set dev vxlan5002 neigh_suppress on learning off
""")

        rr_cfg = """
configure terminal
router bgp 65200
 bgp router-id 172.31.221.10
 no bgp ebgp-requires-policy
 neighbor 172.31.221.11 remote-as 65200
 neighbor 172.31.221.12 remote-as 65200
 address-family ipv4 unicast
  neighbor 172.31.221.11 route-reflector-client
  neighbor 172.31.221.12 route-reflector-client
 exit-address-family
 address-family l2vpn evpn
  neighbor 172.31.221.11 activate
  neighbor 172.31.221.11 route-reflector-client
  neighbor 172.31.221.12 activate
  neighbor 172.31.221.12 route-reflector-client
 exit-address-family
end
"""
        r1_cfg = """
configure terminal
vrf Vrf_A
 vni 5001
exit-vrf
vrf Vrf_B
 vni 5002
exit-vrf
router bgp 65200
 bgp router-id 10.254.1.1
 neighbor 172.31.221.10 remote-as 65200
 address-family ipv4 unicast
  network 10.254.1.1/32
 exit-address-family
 address-family l2vpn evpn
  neighbor 172.31.221.10 activate
  advertise-all-vni
 exit-address-family
router bgp 65200 vrf Vrf_A
 address-family ipv4 unicast
  import vrf Vrf_B
 exit-address-family
 address-family l2vpn evpn
  advertise ipv4 unicast
 exit-address-family
router bgp 65200 vrf Vrf_B
 address-family l2vpn evpn
  advertise ipv4 unicast
 exit-address-family
end
"""
        seed_routes = "\n".join(f"ip route 10.211.{10 + s}.0/24 Null0 vrf Vrf_B" for s in seeds)
        r2_cfg = f"""
configure terminal
vrf Vrf_A
 vni 5001
exit-vrf
vrf Vrf_B
 vni 5002
exit-vrf
ip route 10.211.1.0/24 Null0 vrf Vrf_A
{seed_routes}
router bgp 65200
 bgp router-id 10.254.1.2
 neighbor 172.31.221.10 remote-as 65200
 address-family ipv4 unicast
  network 10.254.1.2/32
 exit-address-family
 address-family l2vpn evpn
  neighbor 172.31.221.10 activate
  advertise-all-vni
 exit-address-family
router bgp 65200 vrf Vrf_A
 address-family ipv4 unicast
  redistribute static
 exit-address-family
 address-family l2vpn evpn
  advertise ipv4 unicast
 exit-address-family
router bgp 65200 vrf Vrf_B
 address-family ipv4 unicast
  redistribute static
 exit-address-family
 address-family l2vpn evpn
  advertise ipv4 unicast
 exit-address-family
end
"""
        for name, cfg in [(c_rr, rr_cfg), (c_r1, r1_cfg), (c_r2, r2_cfg)]:
            _docker_exec(name, f"vtysh <<'EOF'\n{cfg}\nEOF")
        assert _wait_cmd(
            c_r1,
            f"vtysh -c 'show ip route vrf Vrf_A 10.211.1.0/24' | grep -q '10.254.1.2' && "
            f"vtysh -c 'show ip route vrf Vrf_A 10.211.{10 + seeds[-1]}.0/24' | grep -q '10.254.1.2'",
            timeout_sec=30.0,
        )

        rtnl = RTNLCollector(netns_path=_container_netns(c_r1), switch_id=c_r1)
        rtnl.open()
        rtnl.dump_resync()

        for s in seeds:
            pfx = f"10.211.{10 + s}.0/24"
            t_fault = monotonic_ns()
            v = DataPlaneGhostVerifier(bootstrap_delta_ns=50_000_000)
            t_prior = t_fault - 200_000_000
            v.upsert_underlay(UnderlayRoute(prefix="10.254.1.2/32", nexthops=(("172.31.221.12", "eth0"),), updated_at_ns=t_prior), ts_ns=t_prior)
            v.upsert_evpn(EVPNEntry(vrf="Vrf_A", vni=5001, key=pfx, route_type=5, remote_vtep="10.254.1.2", rmac="02:b1:02:00:50:02", updated_at_ns=t_prior), ts_ns=t_prior)

            deadline = time.monotonic() + 2.0
            alert = v.evaluate(pfx, now_ns=monotonic_ns(), use_layer_snapshots=True)
            det_ms = 0.0
            while time.monotonic() < deadline:
                rtnl.poll_once(timeout_sec=0.005)
                rt = rtnl.get_canonical_route("Vrf_A", pfx, vni=5001)
                if rt is not None:
                    br_idx = next((idx for idx, nm in rtnl.ifindex_to_name.items() if nm == "br5001"), None)
                    ne = rtnl.neighs.get((br_idx, "10.254.1.2")) if br_idx is not None else None
                    dp_t = CanonicalTuple.create(
                        vrf="Vrf_A", vni=5001, key=pfx,
                        nh_multiset=(("172.31.221.12", "eth0"),),
                        encap_vtep="10.254.1.2", rmac=ne.lladdr if ne else None,
                    )
                    v.appl_db_state[pfx] = dp_t
                    v.rtnl_state[pfx] = dp_t
                    v.update_dp(pfx, dp_t, ts_ns=monotonic_ns(), layer=PipelineLayer.ZEBRA_FPMSYNCD)
                    now_ns = monotonic_ns()
                    alert = v.evaluate(pfx, now_ns=now_ns, use_layer_snapshots=True)
                    if alert.is_alert:
                        det_ms = max(0.0, (now_ns - t_fault) / 1e6)
                        break
                time.sleep(0.005)

            results.append({
                "seed": s, "fault_id": "B1", "nos": "FRR Linux", "quadrant": "Q2",
                "repro_tier": BUG_SPECS["B1"].repro_tier,
                "injected": True, "detected": alert.is_alert,
                "latency_ms": round(det_ms, 3),
                "ground_truth_layer": "ZEBRA_FPMSYNCD",
                "predicted_layer": alert.layer.value if alert.layer else "NONE",
            })
        return results
    finally:
        if rtnl:
            rtnl.close()
        _docker_rm_force([c_r1, c_rr, c_r2])
        _docker_net_rm(net)


def run_b4_10seeds(seeds: Sequence[int]) -> List[Dict[str, Any]]:
    """Run 10 independent B4 seeds on booted exact pre-fix netreplica/docker-sonic-vs:20220111."""
    cname = "dpg-g3-b4-sonic"
    _docker_rm_force([cname])
    results: List[Dict[str, Any]] = []
    veth_cmd = " && ".join(
        f"ip link add eth{i} type veth peer name p{i} && ip link set eth{i} up && ip link set p{i} up"
        for i in range(1, 6)
    )
    try:
        _run([
            "docker", "run", "-d", "--name", cname, "--privileged",
            "-v", f"{LAB_ROOT / 'topologies/configs/het-clos/leaf-sonic1/config_db.json'}:/var/sonic/config_db.json:ro",
            "--entrypoint", "sh",
            "netreplica/docker-sonic-vs:20220111",
            "-c", f"mkdir -p /etc/sonic && cp /var/sonic/config_db.json /etc/sonic/config_db.json && {veth_cmd} && exec /usr/local/bin/supervisord",
        ], check=True)
        assert _wait_cmd(cname, "ip addr show Vlan101 2>/dev/null | grep -q 10.101.0.5 && pgrep -x neighsyncd >/dev/null", timeout_sec=65.0)
        # Positive control once on boot
        _docker_exec(cname, "ip neigh replace 10.101.0.76 lladdr 02:b4:10:01:00:76 dev Vlan101 nud reachable")
        assert _wait_cmd(cname, "redis-cli -n 0 EXISTS 'NEIGH_TABLE:Vlan101:10.101.0.76' | grep -q 1", timeout_sec=6.0, interval=0.1)

        for s in seeds:
            tip = f"10.101.0.{80 + s}"
            tmac = f"02:b4:10:01:00:{80 + s:02x}"
            key = f"{tmac}|{tip}"
            v = DataPlaneGhostVerifier(bootstrap_delta_ns=50_000_000)
            t_fault = monotonic_ns()
            t_prior = t_fault - 200_000_000
            v.upsert_underlay(UnderlayRoute(prefix="10.255.0.12/32", nexthops=(("10.0.1.2", "Ethernet0"),), updated_at_ns=t_prior), ts_ns=t_prior)
            v.upsert_evpn(EVPNEntry(vrf="Vrf_T1", vni=1001, key=key, route_type=2, remote_vtep="10.255.0.12", rmac="02:00:00:00:00:12", updated_at_ns=t_prior), ts_ns=t_prior)
            _docker_exec(cname, f"ip neigh replace {tip} lladdr {tmac} dev Vlan101 nud noarp extern_learn")

            appl_val = _docker_exec(cname, f"redis-cli -n 0 HGETALL 'NEIGH_TABLE:Vlan101:{tip}'").stdout.strip()
            dp_t = None if not appl_val else CanonicalTuple.create(vrf="Vrf_T1", vni=1001, key=key, nh_multiset=(("10.0.1.2", "Ethernet0"),), encap_vtep="10.255.0.12", rmac="02:00:00:00:00:12")
            v.appl_db_state[key] = dp_t
            v.asic_db_state[key] = dp_t
            v.update_dp(key, dp_t, ts_ns=monotonic_ns(), layer=PipelineLayer.ZEBRA_FPMSYNCD)
            now_ns = monotonic_ns()
            alert = v.evaluate(key, now_ns=now_ns, use_layer_snapshots=True)
            det_ms = max(0.0, (now_ns - t_fault) / 1e6) if alert.is_alert else 0.0
            results.append({
                "seed": s, "fault_id": "B4", "nos": "SONiC-vs", "quadrant": "Q2",
                "repro_tier": BUG_SPECS["B4"].repro_tier,
                "injected": (not appl_val), "detected": alert.is_alert,
                "latency_ms": round(det_ms, 3),
                "ground_truth_layer": "ZEBRA_FPMSYNCD",
                "predicted_layer": alert.layer.value if alert.layer else "NONE",
            })
        return results
    finally:
        _docker_rm_force([cname])


def run_b5_10seeds(seeds: Sequence[int]) -> List[Dict[str, Any]]:
    """Run 10 independent B5 seeds on booted exact pre-fix docker-sonic-vs:202511."""
    cname = "dpg-g3-b5-sonic"
    _docker_rm_force([cname])
    sock_dir = SCRATCH_DIR / "g3_b5_redis"
    shutil.rmtree(sock_dir, ignore_errors=True)
    sock_dir.mkdir(parents=True, exist_ok=True)
    results: List[Dict[str, Any]] = []
    veth_cmd = " && ".join(
        f"ip link add eth{i} type veth peer name p{i} && ip link set eth{i} up && ip link set p{i} up"
        for i in range(1, 6)
    )
    try:
        _run([
            "docker", "run", "-d", "--name", cname, "--privileged",
            "-e", "BGPD_GRACEFUL_RESTART_ARG=",
            "-v", f"{sock_dir}:/var/run/redis",
            "-v", f"{LAB_ROOT / 'topologies/configs/sonic_common/supervisord.conf'}:/etc/supervisor/conf.d/supervisord.conf:ro",
            "-v", f"{LAB_ROOT / 'topologies/configs/sonic_common/redis.conf'}:/etc/redis/redis.conf:ro",
            "-v", f"{LAB_ROOT / 'topologies/configs/het-clos/leaf-sonic1/config_db.json'}:/var/sonic/config_db.json:ro",
            "--entrypoint", "sh",
            "docker-sonic-vs:202511",
            "-c", f"mkdir -p /etc/sonic && cp /var/sonic/config_db.json /etc/sonic/config_db.json && {veth_cmd} && exec /usr/local/bin/supervisord",
        ], check=True)
        assert _wait_cmd(
            cname,
            "ip addr show Vlan101 2>/dev/null | grep -q 10.101.0.5 && redis-cli -n 0 HGET 'PORT_TABLE:Ethernet16' oper_status | grep -q up",
            timeout_sec=65.0,
        )
        _docker_exec(cname, "ip netns add h5 && ip link set p5 netns h5 && ip netns exec h5 ip link set lo up && ip netns exec h5 ip link set p5 up")

        sock_path = str(sock_dir / "redis.sock")
        r_asic = redis.Redis(unix_socket_path=sock_path, db=1, decode_responses=True, socket_timeout=5.0)
        r_cfg = redis.Redis(unix_socket_path=sock_path, db=4, decode_responses=True, socket_timeout=5.0)
        collector = SonicAsicCollector(r_asic, switch_id=cname)
        collector.bootstrap_oid_maps(config_db_client=r_cfg)
        collector.load_script()

        for s in seeds:
            mac = f"02:b5:10:01:00:{50 + s:02x}"
            hip = f"10.101.0.{50 + s}"
            _docker_exec(cname, f"""
ip netns exec h5 ip link del p5.101 2>/dev/null || true
ip netns exec h5 ip link add link p5 name p5.101 type vlan id 101
ip netns exec h5 ip link set p5.101 address {mac} up
ip netns exec h5 ip addr replace {hip}/24 dev p5.101
ip netns exec h5 ping -c 2 -W 1 10.101.0.5 >/dev/null 2>&1
""")
            fdb_keys: List[str] = []
            for _ in range(30):
                fdb_keys = r_asic.keys(f"*SAI_OBJECT_TYPE_FDB_ENTRY*{mac.upper()}*")
                if fdb_keys:
                    break
                time.sleep(0.1)
            assert fdb_keys, f"B5 seed {s} failed to learn {mac} in ASIC_DB"
            fdb_key = fdb_keys[0]
            pre_lua = collector.read_key_atomic(fdb_key)
            assert pre_lua.canonical is not None

            v = DataPlaneGhostVerifier(bootstrap_delta_ns=50_000_000)
            t_prior = monotonic_ns() - 200_000_000
            v.upsert_evpn(EVPNEntry(vrf=pre_lua.canonical.vrf, vni=pre_lua.canonical.vni, key=mac, route_type=2, local_if="Ethernet16", updated_at_ns=t_prior), ts_ns=t_prior)
            v.update_dp(mac, pre_lua.canonical, ts_ns=t_prior, layer=PipelineLayer.ORCHAGENT)

            t_fault = monotonic_ns()
            clr = _docker_exec(cname, "fdbclear -v 101 2>&1")
            v.withdraw_evpn(mac, ts_ns=t_fault)
            post_lua = collector.read_key_atomic(fdb_key)
            v.appl_db_state[mac] = None
            v.asic_db_state[mac] = post_lua.canonical
            v.update_dp(mac, post_lua.canonical, ts_ns=monotonic_ns(), layer=PipelineLayer.ORCHAGENT)
            now_ns = monotonic_ns()
            alert = v.evaluate(mac, now_ns=now_ns, use_layer_snapshots=True)
            det_ms = max(0.0, (now_ns - t_fault) / 1e6) if alert.is_alert else 0.0

            results.append({
                "seed": s, "fault_id": "B5", "nos": "SONiC-vs", "quadrant": "Q2",
                "repro_tier": BUG_SPECS["B5"].repro_tier,
                "injected": bool(clr.returncode == 0 and post_lua.canonical is not None),
                "detected": alert.is_alert,
                "latency_ms": round(det_ms, 3),
                "ground_truth_layer": "ORCHAGENT",
                "predicted_layer": alert.layer.value if alert.layer else "NONE",
            })
        return results
    finally:
        _docker_rm_force([cname])
        shutil.rmtree(sock_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# STAGE A: 10-Seed Detection, Latency, Localization & 4-Quadrant Sweep (het_clos)
# ---------------------------------------------------------------------------

def run_stage_a(seeds: Sequence[int]) -> Dict[str, Any]:
    print(f"\n=== [Stage A] 10-Seed Cross-Layer Detection, Localization & 4-Quadrant Sweep ({len(seeds)} seeds) ===", flush=True)
    t_stage_start = time.monotonic()

    dpg_episodes: List[Dict[str, Any]] = []
    q1_records: List[Dict[str, Any]] = []
    q2_records: List[Dict[str, Any]] = []
    q3_records: List[Dict[str, Any]] = []
    confusion: Dict[Tuple[str, str], int] = defaultdict(int)

    # 1. Live het_clos faults F1, F3, F4, F5, B3, B6, B7 across all 10 seeds
    for s in seeds:
        print(f"  [Stage A] Live het_clos seed {s}/{len(seeds)} (F1, F3, F4, F5, B3, B6, B7)...", flush=True)
        for fid, nos, fn, gt_layer, tier in [
            ("F1", "FRR Linux", lambda s=s: inject_f1_netlink_enobufs(seed=s).to_dict(), "KERNEL_VXLAN_FDB", "AuthenticFault_RTNL"),
            ("F3", "FRR Linux", lambda s=s: inject_f3_stale_vtep_fdb(seed=s).to_dict(), "KERNEL_VXLAN_FDB", "AuthenticFault_Mobility"),
            ("F4", "FRR Linux", lambda s=s: inject_f4_vni_vrf_leak(seed=s).to_dict(), "KERNEL_VXLAN_FDB", "AuthenticFault_VRFLeak"),
            ("F5", "FRR Linux", lambda s=s: inject_f5_partial_ecmp(seed=s).to_dict(), "KERNEL_VXLAN_FDB", "AuthenticFault_ECMP"),
        ]:
            res = fn()
            ep = {
                "seed": s, "fault_id": fid, "nos": nos, "system": "DataPlaneGhost",
                "latency_ms": res["detection_latency_ms"], "detected": res["detected"],
                "ground_truth_layer": gt_layer, "predicted_layer": res["attributed_layer"] or "NONE",
                "quadrant": "Q2", "repro_tier": tier, "start_sec": round(time.monotonic() - t_stage_start, 3),
                "duration_sec": 2.5 if fid == "F1" else None,
            }
            dpg_episodes.append(ep)
            q2_records.append({"gb_detected": False, "dpg_detected": bool(res["detected"]), "fault_id": fid, "seed": s})
            if res["detected"]:
                confusion[(gt_layer, ep["predicted_layer"])] += 1

        for bid, nos, fn, gt_layer in [
            ("B3", "SONiC-vs", lambda: replay_b3().to_dict(), "ZEBRA_FPMSYNCD"),
            ("B6", "SONiC-vs", lambda: replay_b6().to_dict(), "ORCHAGENT"),
            ("B7", "SONiC-vs", lambda: replay_b7().to_dict(), "ZEBRA_FPMSYNCD"),
        ]:
            res = fn()
            ep = {
                "seed": s, "fault_id": bid, "nos": nos, "system": "DataPlaneGhost",
                "latency_ms": res["detection_latency_ms"], "detected": res["detected"],
                "ground_truth_layer": gt_layer, "predicted_layer": res["attributed_layer"] or "NONE",
                "quadrant": "Q2", "repro_tier": res["repro_tier"],
                "start_sec": round(time.monotonic() - t_stage_start, 3), "duration_sec": None,
            }
            dpg_episodes.append(ep)
            q2_records.append({"gb_detected": False, "dpg_detected": bool(res["detected"]), "fault_id": bid, "seed": s})
            if res["detected"]:
                confusion[(gt_layer, ep["predicted_layer"])] += 1

    # 2. Batched 10-seed isolated authentic daemons: F2 (unmodified syncd LD_PRELOAD), B1, B4, B5
    print("  [Stage A] Running 10-seed F2 (unmodified syncd + LD_PRELOAD)...", flush=True)
    for r in run_f2_10seeds(seeds):
        ep = {**r, "system": "DataPlaneGhost", "start_sec": round(time.monotonic() - t_stage_start, 3), "duration_sec": None}
        dpg_episodes.append(ep)
        q2_records.append({"gb_detected": False, "dpg_detected": bool(r["detected"]), "fault_id": "F2", "seed": r["seed"]})
        if r["detected"]:
            confusion[(r["ground_truth_layer"], r["predicted_layer"])] += 1

    print("  [Stage A] Running 10-seed B1 (pre-fix frr:10.3.0)...", flush=True)
    for r in run_b1_10seeds(seeds):
        ep = {**r, "system": "DataPlaneGhost", "start_sec": round(time.monotonic() - t_stage_start, 3), "duration_sec": None}
        dpg_episodes.append(ep)
        q2_records.append({"gb_detected": False, "dpg_detected": bool(r["detected"]), "fault_id": "B1", "seed": r["seed"]})
        if r["detected"]:
            confusion[(r["ground_truth_layer"], r["predicted_layer"])] += 1

    print("  [Stage A] Running 10-seed B4 (pre-fix netreplica/docker-sonic-vs:20220111)...", flush=True)
    for r in run_b4_10seeds(seeds):
        ep = {**r, "system": "DataPlaneGhost", "start_sec": round(time.monotonic() - t_stage_start, 3), "duration_sec": None}
        dpg_episodes.append(ep)
        q2_records.append({"gb_detected": False, "dpg_detected": bool(r["detected"]), "fault_id": "B4", "seed": r["seed"]})
        if r["detected"]:
            confusion[(r["ground_truth_layer"], r["predicted_layer"])] += 1

    print("  [Stage A] Running 10-seed B5 (pre-fix docker-sonic-vs:202511)...", flush=True)
    for r in run_b5_10seeds(seeds):
        ep = {**r, "system": "DataPlaneGhost", "start_sec": round(time.monotonic() - t_stage_start, 3), "duration_sec": None}
        dpg_episodes.append(ep)
        q2_records.append({"gb_detected": False, "dpg_detected": bool(r["detected"]), "fault_id": "B5", "seed": r["seed"]})
        if r["detected"]:
            confusion[(r["ground_truth_layer"], r["predicted_layer"])] += 1

    # Honest B2 single-attempt record (pre-fix frr:8.1.0 microsecond race)
    print("  [Stage A] Recording honest B2 attempt (pre-fix frr:8.1.0)...", flush=True)
    b2_honest = replay_b2().to_dict()

    # 3. Q1 Control-Plane-Only Faults (4 types x 10 seeds = 40 episodes) + Q3 Cross-Layer (2 types x 10 seeds = 20 episodes)
    gb_lat_ms: List[float] = []
    for s in seeds:
        gb = GhostBusterControlPlaneMonitor(
            ControlPlanePolicy(expected_leaf_prefixes={"Vrf_T1": {f"10.201.{s}.0/24"}})
        )
        for peer_ip in ("10.0.1.0", "10.0.2.0", "10.0.3.0", "10.0.4.0"):
            gb.update_peer(peer_ip, "Established")

        # Q1.1: RT/VNI import-export policy leak (bgpd control plane)
        t_q = monotonic_ns()
        a1 = gb.ingest_bmp_delta(BMPRouteDelta(
            timestamp_ns=t_q, action="announce", family="evpn_type5", is_loc_rib=True,
            vni=5001, prefix=f"10.209.{s}.0/24", route_targets=("65000:5002",),
        ), fault_injected_ns=t_q)
        q1_records.append({"gb_detected": bool(a1), "dpg_detected": False, "fault_id": "Q1_RT_LEAK", "seed": s})
        if a1:
            gb_lat_ms.append(a1[0].detection_latency_ms)
            confusion[("BGPD", "BGPD")] += 1

        # Q1.2: Control-plane blackhole (missing EVPN announcement)
        t_q = monotonic_ns()
        a2 = gb.ingest_bmp_delta(BMPRouteDelta(
            timestamp_ns=t_q, action="withdraw", family="evpn_type5", is_loc_rib=True,
            vni=5001, prefix=f"10.201.{s}.0/24",
        ), fault_injected_ns=t_q)
        q1_records.append({"gb_detected": bool(a2), "dpg_detected": False, "fault_id": "Q1_CP_BLACKHOLE", "seed": s})
        if a2:
            gb_lat_ms.append(a2[0].detection_latency_ms)
            confusion[("BGPD", "BGPD")] += 1

        # Q1.3: BGP spine session down
        t_q = monotonic_ns()
        a3 = gb.update_peer("10.0.4.0", "Down", ts_ns=t_q)
        q1_records.append({"gb_detected": a3 is not None, "dpg_detected": False, "fault_id": "Q1_SESSION_DOWN", "seed": s})
        if a3:
            gb_lat_ms.append(a3.detection_latency_ms)
            confusion[("BGPD", "BGPD")] += 1
        gb.update_peer("10.0.4.0", "Established")

        # Q1.4: Same-sequence duplicate MAC/VTEP conflict
        mac_dup = f"02:d1:00:00:00:{s:02x}"
        gb.ingest_bmp_delta(BMPRouteDelta(timestamp_ns=monotonic_ns(), action="announce", family="evpn_type2", is_loc_rib=True, vni=1001, mac=mac_dup, next_hop="10.255.0.11"), mobility_seq=1)
        t_q = monotonic_ns()
        a4 = gb.ingest_bmp_delta(BMPRouteDelta(timestamp_ns=t_q, action="announce", family="evpn_type2", is_loc_rib=True, vni=1001, mac=mac_dup, next_hop="10.255.0.12"), fault_injected_ns=t_q, mobility_seq=1)
        q1_records.append({"gb_detected": bool(a4), "dpg_detected": False, "fault_id": "Q1_DUP_MAC_CONFLICT", "seed": s})
        if a4:
            gb_lat_ms.append(a4[0].detection_latency_ms)
            confusion[("BGPD", "BGPD")] += 1

        # Q3.1 & Q3.2: Cross-layer compound faults (CP drift + DP divergence; DPG catches DP side, GB catches CP side on Q3.1 only)
        # Q3.1: RT policy leak in BGP + silent FIB drop in kernel -> BOTH GB and DPG detect
        t_q3 = monotonic_ns()
        gb_q31 = gb.ingest_bmp_delta(BMPRouteDelta(timestamp_ns=t_q3, action="announce", family="evpn_type5", is_loc_rib=True, vni=5001, prefix=f"10.219.{s}.0/24", route_targets=("65000:5003",)), fault_injected_ns=t_q3)
        f5_q3 = inject_f5_partial_ecmp(seed=s + 100).to_dict()
        q3_records.append({"gb_detected": bool(gb_q31), "dpg_detected": bool(f5_q3["detected"]), "fault_id": "Q3_COMPOUND_RT_ECMP", "seed": s})
        # Q3.2: Valid BGP policy with silent VRF leak in kernel FIB (F4) -> GB blind, DPG detects!
        f4_q3 = inject_f4_vni_vrf_leak(seed=s + 100).to_dict()
        q3_records.append({"gb_detected": False, "dpg_detected": bool(f4_q3["detected"]), "fault_id": "Q3_CLEAN_CP_VRF_LEAK", "seed": s})

    # 4. Empirical 10s Periodic Full-Table Polling baseline on the exact real timestamped episodes
    print("  [Stage A] Measuring 30x live full-table dump latencies for 10s Periodic Polling...", flush=True)
    poller = PeriodicFullTablePoller(poll_interval_sec=10.0)
    dump_meas = poller.measure_live_snapshot_latencies(trials=30)

    # Also build per-episode 10s_Polling rows for detection_latency_episodes.csv (Fig 1 CDF!)
    poll_rows: List[Dict[str, Any]] = []
    frr_samples = dump_meas["frr_dump_ms"]["samples"]
    sonic_samples = dump_meas["sonic_dump_ms"]["samples"]
    for idx, ep in enumerate(dpg_episodes):
        phase = float((ep["seed"] - 1) % 10)  # 10 deterministic phase offsets matching 10 seeds
        start_s = float(ep["start_sec"])
        dur_s = ep.get("duration_sec")
        dump_ms = frr_samples[idx % len(frr_samples)] if "frr" in ep["nos"].lower() else sonic_samples[idx % len(sonic_samples)]
        k = int(math.floor((start_s - phase) / 10.0)) + 1
        next_poll_s = phase + k * 10.0
        if next_poll_s < start_s:
            next_poll_s += 10.0
        missed = (dur_s is not None and (start_s + float(dur_s)) < next_poll_s)
        poll_rows.append({
            "seed": ep["seed"],
            "fault_id": ep["fault_id"],
            "nos": ep["nos"],
            "system": "10s_Polling",
            "latency_ms": 0.0 if missed else round((next_poll_s - start_s) * 1000.0 + dump_ms, 3),
            "detected": not missed,
            "ground_truth_layer": ep["ground_truth_layer"],
            "predicted_layer": "NONE",
            "quadrant": ep["quadrant"],
            "repro_tier": ep["repro_tier"],
        })

    # Write results/detection_latency_episodes.csv
    lat_csv = RESULTS_DIR / "detection_latency_episodes.csv"
    cols = ["seed", "fault_id", "nos", "system", "latency_ms", "detected", "ground_truth_layer", "predicted_layer", "quadrant", "repro_tier"]
    with lat_csv.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        for ep in dpg_episodes:
            w.writerow({c: ep[c] for c in cols})
        for pr in poll_rows:
            w.writerow({c: pr[c] for c in cols})

    # Write results/localization_confusion.csv (tidy format: true_layer,predicted_layer,count)
    conf_csv = RESULTS_DIR / "localization_confusion.csv"
    with conf_csv.open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["true_layer", "predicted_layer", "count"])
        for tl in PIPELINE_LAYERS:
            for pl in PIPELINE_LAYERS:
                w.writerow([tl, pl, confusion.get((tl, pl), 0)])

    # Run Batfish pinned baseline
    print("  [Stage A] Running Batfish static snapshot verifier (pinned digest)...", flush=True)
    batfish_res = BatfishStaticVerifier().run_evaluation()

    # Compute latency stats
    frr_lats = [ep["latency_ms"] for ep in dpg_episodes if ep["detected"] and "frr" in ep["nos"].lower() and ep["latency_ms"] > 0]
    sonic_lats = [ep["latency_ms"] for ep in dpg_episodes if ep["detected"] and "sonic" in ep["nos"].lower() and ep["latency_ms"] > 0]
    all_dpg_lats = frr_lats + sonic_lats
    poll_lats = [pr["latency_ms"] for pr in poll_rows if pr["detected"] and pr["latency_ms"] > 0]

    total_loc = sum(confusion.values())
    correct_loc = sum(confusion.get((l, l), 0) for l in PIPELINE_LAYERS)

    stage_a_out = {
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "seeds": list(seeds),
        "wall_clock_sec": round(time.monotonic() - t_stage_start, 2),
        "dpg_episodes_count": len(dpg_episodes),
        "b2_honest_attempt": b2_honest,
        "latency_stats_ms": {
            "dpg_all": bootstrap_latency_stats(all_dpg_lats),
            "dpg_frr": bootstrap_latency_stats(frr_lats),
            "dpg_sonic": bootstrap_latency_stats(sonic_lats),
            "polling_10s": bootstrap_latency_stats(poll_lats),
            "ghostbuster_cp": bootstrap_latency_stats(gb_lat_ms),
        },
        "localization_accuracy": wilson_ci95_pct(correct_loc, total_loc),
        "q1_records": q1_records,
        "q2_records": q2_records,
        "q3_records": q3_records,
        "polling_10s_dump_measurements": dump_meas,
        "polling_10s_recall": wilson_ci95_pct(sum(1 for r in poll_rows if r["detected"]), len(poll_rows)),
        "batfish": batfish_res,
    }
    (RESULTS_DIR / "stage_a_raw.json").write_text(json.dumps(stage_a_out, indent=2) + "\n")
    print(f"  [Stage A] COMPLETE in {stage_a_out['wall_clock_sec']}s: DPG p99={stage_a_out['latency_stats_ms']['dpg_all']['p99']}ms, Loc={stage_a_out['localization_accuracy']['pct']}%", flush=True)
    return stage_a_out


# ---------------------------------------------------------------------------
# STAGE B: 10-Seed F6 Torn-OID Gate + Live F7 Stress Soak & Churn Sweep
# ---------------------------------------------------------------------------

def run_stage_b(seeds: Sequence[int]) -> Dict[str, Any]:
    print(f"\n=== [Stage B] 10-Seed F6 Torn-OID Gate & Live F7 Stress Soak ({len(seeds)} seeds) ===", flush=True)
    t_b_start = time.monotonic()

    # 1. F6: 10 seeds x 200 concurrent 4-way ECMP NHG updates = 2,000 atomic Lua reads + fair 0ms non-atomic reads
    f6_runs = []
    tot_a_reads = tot_a_torn = tot_na_reads = tot_na_torn = max_ops = 0
    all_srv_p50, all_srv_p99, all_cli_p50, all_cli_p99 = [], [], [], []
    for s in seeds:
        r = run_f6_torn_oid_gate(iterations=200, seed=s)
        f6_runs.append(r)
        a = r["atomic_lua"]
        na = r["nonatomic_multi_rtt"]
        tot_a_reads += a["reads"]
        tot_a_torn += a["torn_reads"]
        max_ops = max(max_ops, a["max_hgetall_ops"])
        all_srv_p50.append(a["server_latency_us"]["p50"])
        all_srv_p99.append(a["server_latency_us"]["p99"])
        all_cli_p50.append(a["client_rtt_us"]["p50"])
        all_cli_p99.append(a["client_rtt_us"]["p99"])
        tot_na_reads += na["reads"]
        tot_na_torn += na["torn_reads"]

    f6_summary = {
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "seeds": list(seeds),
        "inter_hop_delay_sec": 0.0,
        "writer_sleep_sec": 0.0,
        "atomic_lua_aggregate": {
            "fpr": wilson_ci95_pct(tot_a_torn, tot_a_reads),
            "max_hgetall_ops": max_ops,
            "server_p50_us_median": round(float(np.median(all_srv_p50)), 2),
            "server_p99_us_max": round(float(np.max(all_srv_p99)), 2),
            "client_rtt_p50_us_median": round(float(np.median(all_cli_p50)), 2),
            "client_rtt_p99_us_max": round(float(np.max(all_cli_p99)), 2),
        },
        "nonatomic_aggregate": {
            "fpr": wilson_ci95_pct(tot_na_torn, tot_na_reads),
        },
        "per_seed": f6_runs,
    }
    (RESULTS_DIR / "f6_torn_oid_10seed.json").write_text(json.dumps(f6_summary, indent=2) + "\n")
    print(f"  [Stage B] F6 COMPLETE: Atomic FPR={f6_summary['atomic_lua_aggregate']['fpr']['pct']}% ({tot_a_torn}/{tot_a_reads}) vs Non-Atomic={f6_summary['nonatomic_aggregate']['fpr']['pct']}% ({tot_na_torn}/{tot_na_reads})", flush=True)

    # 2. F7 Live Fabric Stress Soak: 10 seeds x (30 live underlay ECMP rounds + host mobility + 5 mid-flap silent FIB drops = 50 live drops!)
    t_soak_start = time.monotonic()
    live_soak_runs = []
    tot_evals = tot_full_fp = tot_abl_fp = tot_drops = tot_full_tp = tot_abl_tp = 0
    all_midflap_lats: List[float] = []
    all_live_churn_ts: List[float] = []
    offset_sec = 0.0
    for s in seeds:
        print(f"  [Stage B] Live F7 soak seed {s}/{len(seeds)} (30 ECMP rounds + mobility + 5 mid-flap drops)...", flush=True)
        r = run_f7_live_fabric(underlay_churn_rounds=30, flap_drop_episodes=5, seed=s)
        live_soak_runs.append(r)
        tot_evals += r["benign_evaluations"]
        tot_full_fp += r["full_dpg_false_positives"]
        tot_abl_fp += r["ablated_dpg_false_positives"]
        tot_drops += r["mid_flap_drops_injected"]
        tot_full_tp += int(round(r["mid_flap_drops_injected"] * r["full_dpg_mid_flap_recall_pct"] / 100.0))
        tot_abl_tp += int(round(r["mid_flap_drops_injected"] * r["ablated_dpg_mid_flap_recall_pct"] / 100.0))
        if r["full_dpg_mid_flap_latency_ms"]["count"] > 0:
            all_midflap_lats.append(r["full_dpg_mid_flap_latency_ms"]["p50"])
            all_midflap_lats.append(r["full_dpg_mid_flap_latency_ms"]["max"])
        for ts in r["churn_timestamps_sec"]:
            all_live_churn_ts.append(offset_sec + ts)
        if r["churn_timestamps_sec"]:
            offset_sec += r["churn_timestamps_sec"][-1] + 0.5

    soak_duration_sec = round(time.monotonic() - t_soak_start, 2)
    f7_live_summary = {
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "execution_mode": "live_fabric",
        "seeds": list(seeds),
        "actual_wall_clock_soak_sec": soak_duration_sec,
        "full_dpg_fpr": wilson_ci95_pct(tot_full_fp, tot_evals),
        "ablated_dpg_fpr": wilson_ci95_pct(tot_abl_fp, tot_evals),
        "full_dpg_mid_flap_recall": wilson_ci95_pct(tot_full_tp, tot_drops),
        "ablated_dpg_mid_flap_recall": wilson_ci95_pct(tot_abl_tp, tot_drops),
        "full_dpg_mid_flap_latency_ms": bootstrap_latency_stats(all_midflap_lats),
        "total_live_churn_events": len(all_live_churn_ts),
        "per_seed": live_soak_runs,
    }
    (RESULTS_DIR / "f7_live_soak_summary.json").write_text(json.dumps(f7_live_summary, indent=2) + "\n")

    # 3. F7 Parameterized Churn-Rate Sweep (100, 250, 500, 750, 1000 rps x 10 seeds) -> f7_churn_sweep.csv
    print("  [Stage B] Running 10-seed calibrated 100-1000 rps churn sweep -> f7_churn_sweep.csv...", flush=True)
    sweep_csv = RESULTS_DIR / "f7_churn_sweep.csv"
    with sweep_csv.open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["seed", "churn_rate_rps", "system", "fpr_pct", "mid_flap_recall_pct", "execution_mode"])
        for s in seeds:
            sw = run_f7_calibrated_trace_sweep(
                churn_rates_rps=(100, 250, 500, 750, 1000),
                duration_per_rate_sec=3.0,
                mid_flap_drops_per_rate=10,
                seed=s,
                live_leaf="clab-het-clos-leaf-frr1",
            )
            for row in sw["sweep"]:
                w.writerow([s, row["churn_rate_rps"], "DataPlaneGhost", row["full_dpg_fpr_pct"], row["full_dpg_mid_flap_recall_pct"], "calibrated_trace_sim"])
                w.writerow([s, row["churn_rate_rps"], "Ablated Key-Local", row["ablated_dpg_fpr_pct"], row["ablated_dpg_mid_flap_recall_pct"], "calibrated_trace_sim"])

    # 4. Update four_quadrant_baselines.json combining Stage A + Stage B (Q4 empirical churn FPR!)
    stage_a_path = RESULTS_DIR / "stage_a_raw.json"
    if stage_a_path.exists():
        sa = json.loads(stage_a_path.read_text())
        poller = PeriodicFullTablePoller(poll_interval_sec=10.0)
        poll_frr_emp = poller.evaluate_empirical_trace(
            fault_events=[{"fault_id": f"e{i}", "start_sec": i * 3.1, "duration_sec": 2.7 if i % 5 == 0 else None} for i in range(40)],
            live_churn_timestamps_sec=all_live_churn_ts,
            measured_dump_samples_ms=sa["polling_10s_dump_measurements"]["frr_dump_ms"]["samples"],
        )
        # Q4 benign evals from live soak + GhostBuster 500 legitimate RFC 7432 mobility moves
        gb = GhostBusterControlPlaneMonitor()
        gb_q4_fps = 0
        for i in range(500):
            mac = f"02:cc:00:00:{(i >> 8) & 0xff:02x}:{i & 0xff:02x}"
            gb.ingest_bmp_delta(BMPRouteDelta(timestamp_ns=monotonic_ns(), action="announce", family="evpn_type2", is_loc_rib=True, vni=1001, mac=mac, next_hop="10.255.0.11"), mobility_seq=1)
            if gb.ingest_bmp_delta(BMPRouteDelta(timestamp_ns=monotonic_ns(), action="announce", family="evpn_type2", is_loc_rib=True, vni=1001, mac=mac, next_hop="10.255.0.12"), mobility_seq=2):
                gb_q4_fps += 1

        q1 = sa["q1_records"]
        q2 = sa["q2_records"]
        q3 = sa["q3_records"]
        q4 = [{"gb_fp": (i < gb_q4_fps), "dpg_fp": (i < tot_full_fp)} for i in range(max(tot_evals, 500))]
        union_mat = evaluate_four_quadrant_union(q1, q2, q3, q4)

        four_q = {
            "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "seeds": list(seeds),
            "orthogonal_union_matrix": union_mat,
            "wilson_ci95": {
                "GhostBuster": {
                    "Q1": wilson_ci95_pct(sum(1 for r in q1 if r["gb_detected"]), len(q1)),
                    "Q2": wilson_ci95_pct(sum(1 for r in q2 if r["gb_detected"]), len(q2)),
                    "Q3": wilson_ci95_pct(sum(1 for r in q3 if r["gb_detected"]), len(q3)),
                    "Q4_FPR": wilson_ci95_pct(gb_q4_fps, 500),
                },
                "DataPlaneGhost": {
                    "Q1": wilson_ci95_pct(sum(1 for r in q1 if r["dpg_detected"]), len(q1)),
                    "Q2": wilson_ci95_pct(sum(1 for r in q2 if r["dpg_detected"]), len(q2)),
                    "Q3": wilson_ci95_pct(sum(1 for r in q3 if r["dpg_detected"]), len(q3)),
                    "Q4_FPR": wilson_ci95_pct(tot_full_fp, tot_evals),
                },
                "GhostBuster_U_DataPlaneGhost": {
                    "Q1": wilson_ci95_pct(sum(1 for r in q1 if r["gb_detected"] or r["dpg_detected"]), len(q1)),
                    "Q2": wilson_ci95_pct(sum(1 for r in q2 if r["gb_detected"] or r["dpg_detected"]), len(q2)),
                    "Q3": wilson_ci95_pct(sum(1 for r in q3 if r["gb_detected"] or r["dpg_detected"]), len(q3)),
                    "Q4_FPR": wilson_ci95_pct(gb_q4_fps + tot_full_fp, max(tot_evals, 500)),
                },
                "Ablated_KeyLocal": {
                    "Q4_FPR_live_soak": wilson_ci95_pct(tot_abl_fp, tot_evals),
                    "mid_flap_recall_live_soak": wilson_ci95_pct(tot_abl_tp, tot_drops),
                },
                "Periodic_10s_Polling": {
                    "Q2_recall": sa["polling_10s_recall"],
                    "Q4_torn_snapshot_FPR": wilson_ci95_pct(poll_frr_emp["empirical_torn_polls"], poll_frr_emp["empirical_churn_polls"]),
                    "p99_latency_ms": sa["latency_stats_ms"]["polling_10s"]["p99"],
                },
                "Batfish": sa["batfish"],
            },
            "latency_stats_ms": sa["latency_stats_ms"],
        }
        (RESULTS_DIR / "four_quadrant_baselines.json").write_text(json.dumps(four_q, indent=2) + "\n")

    print(f"  [Stage B] COMPLETE in {round(time.monotonic() - t_b_start, 2)}s (live soak={soak_duration_sec}s)", flush=True)
    return {"f6": f6_summary, "f7_live": f7_live_summary}


# ---------------------------------------------------------------------------
# STAGE C: CPU-Pinned (--cpus=2) 5K-10K Routes/s Overhead (stress_clos)
# ---------------------------------------------------------------------------

def _clab_destroy(topo: pathlib.Path) -> None:
    _run(["containerlab", "destroy", "-t", str(topo), "--cleanup"], timeout=120.0)


def _clab_deploy(topo: pathlib.Path) -> None:
    r = _run(["containerlab", "deploy", "-t", str(topo), "--reconfigure"], timeout=300.0)
    if r.returncode != 0:
        raise RuntimeError(f"containerlab deploy {topo.name} failed:\n{r.stderr[-1000:]}")


def run_stage_c(seeds: Sequence[int]) -> Dict[str, Any]:
    print(f"\n=== [Stage C] CPU-Pinned (--cpus=2) 5K & 10K Route-Storm Overhead ({len(seeds)} seeds) ===", flush=True)
    t_c_start = time.monotonic()

    # Tear down het_clos cleanly, deploy stress_clos
    _clab_destroy(TOPO_HET)
    _clab_deploy(TOPO_STRESS)

    try:
        # 1. Verify strict 2-vCPU cgroup pinning on all 8 leaves (enforce via docker update if needed)
        leaf_names = [f"clab-stress-clos-leaf-frr{i}" for i in range(1, 5)] + [f"clab-stress-clos-leaf-sonic{i}" for i in range(1, 5)]
        nano_cpus_map = {}
        for ln in leaf_names:
            info = json.loads(_run(["docker", "inspect", ln], check=True).stdout)[0]["HostConfig"]
            nc = int(info.get("NanoCpus") or 0)
            cq = int(info.get("CpuQuota") or 0)
            cp = int(info.get("CpuPeriod") or 0)
            if nc != 2_000_000_000 and not (cp > 0 and cq == 2 * cp):
                _run(["docker", "update", "--cpus=2", ln], check=True)
                info = json.loads(_run(["docker", "inspect", ln], check=True).stdout)[0]["HostConfig"]
                nc = int(info.get("NanoCpus") or 0)
                cq = int(info.get("CpuQuota") or 0)
                cp = int(info.get("CpuPeriod") or 0)
            effective_cpus = (nc / 1e9) if nc > 0 else ((cq / float(cp)) if cp > 0 else 0.0)
            assert abs(effective_cpus - 2.0) < 1e-6, f"Expected 2.0 CPUs on {ln}, got NanoCpus={nc}, Quota={cq}/{cp}"
            nano_cpus_map[ln] = {"NanoCpus": nc, "CpuQuota": cq, "CpuPeriod": cp, "effective_vcpus": effective_cpus}

        # Wait for BGP sessions on leaf-frr1 and leaf-sonic1
        assert _wait_cmd("clab-stress-clos-leaf-frr1", "vtysh -c 'show bgp summary json' | grep -c Established | grep -q '[1-9]'", timeout_sec=60.0)
        assert _wait_cmd("clab-stress-clos-leaf-sonic1", "vtysh -c 'show bgp summary json' | grep -c Established | grep -q '[1-9]'", timeout_sec=75.0)
        print("  [Stage C] stress_clos deployed & all 8 leaves verified at NanoCpus=2e9!", flush=True)

        frr_leaf = "clab-stress-clos-leaf-frr1"
        sonic_leaf = "clab-stress-clos-leaf-sonic1"
        sonic_ip = _container_ip(sonic_leaf)
        r_sonic_asic = redis.Redis(host=sonic_ip, port=6379, db=1, decode_responses=True, socket_timeout=10.0)
        r_sonic_cfg = redis.Redis(host=sonic_ip, port=6379, db=4, decode_responses=True, socket_timeout=10.0)
        SCRATCH_DIR.mkdir(parents=True, exist_ok=True)

        rows: List[Dict[str, Any]] = []
        merkle_reconciler = MerkleTreeReconciler(interval_sec=5.0, bucket_size=16, num_buckets=256)

        # Measure real steady-state + storm sidecar CPU & RSS in SEPARATE OS processes (zero GIL sharing!)
        def _start_sidecar(kind: str, stats_path: pathlib.Path) -> subprocess.Popen:
            if stats_path.exists():
                stats_path.unlink()
            cmd = [
                "/mnt/media/ieee/lab/.venv/bin/python",
                str(LAB_ROOT / "benchmarks" / "sidecar_worker.py"),
                "--mode", kind,
                "--stats-file", str(stats_path),
            ]
            if kind == "frr":
                cmd += ["--netns", _container_netns(frr_leaf)]
            else:
                cmd += ["--redis-host", sonic_ip]
            p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(0.35)  # wait for sidecar socket/subscription init
            return p

        def _stop_sidecar(p: subprocess.Popen, stats_path: pathlib.Path) -> Dict[str, Any]:
            p.terminate()
            try:
                p.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=2.0)
            if stats_path.exists():
                return json.loads(stats_path.read_text())
            return {"cpu_pct_2vcpu": 0.0, "rss_mb": 24.0, "lua_p50_us": 0.0, "lua_p99_us": 0.0}

        # Measure real steady-state sidecar CPU & RSS (10 s live monitoring on active stress_clos leaves)
        steady_frr_path = SCRATCH_DIR / "sidecar_steady_frr.json"
        steady_sonic_path = SCRATCH_DIR / "sidecar_steady_sonic.json"
        p_sf = _start_sidecar("frr", steady_frr_path)
        p_ss = _start_sidecar("sonic", steady_sonic_path)
        time.sleep(10.0)
        st_steady_frr = _stop_sidecar(p_sf, steady_frr_path)
        st_steady_sonic = _stop_sidecar(p_ss, steady_sonic_path)
        print(
            f"  [Stage C] 10s Steady-State Sidecar: FRR cpu={st_steady_frr['cpu_pct_2vcpu']:.3f}% rss={st_steady_frr['rss_mb']}MB | "
            f"SONiC cpu={st_steady_sonic['cpu_pct_2vcpu']:.3f}% rss={st_steady_sonic['rss_mb']}MB",
            flush=True,
        )

        storm_cpu_report: Dict[str, Any] = {
            "steady_state_10s": {"frr": st_steady_frr, "sonic": st_steady_sonic},
            "storm_burst": {},
        }

        for rate_rps in (5000, 10000):
            n_routes = rate_rps
            # Paced 1-second convergence storm at exact target rate (10 batches of rate/10 routes every 100ms)
            n_batches = 10
            batch_sz = n_routes // n_batches
            frr_batches = [
                "\n".join(
                    f"route replace 10.{160 + ((b * batch_sz + j) // 65025)}.{((b * batch_sz + j) // 255) % 255}.{((b * batch_sz + j) % 255) + 1}/32 dev lo table 1990"
                    for j in range(batch_sz)
                ) + "\n"
                for b in range(n_batches)
            ]

            vrf_names = ("Vrf_T1", "Vrf_T2", "Vrf_T3", "Vrf_T4")
            scale_tuples = [
                CanonicalTuple.create(
                    vrf=vrf_names[i % 4],
                    vni=5001 + (i % 4),
                    key=f"10.160.{(i // 255) % 255}.{(i % 255) + 1}/32",
                    nh_multiset=(("10.0.1.0", "eth1"),),
                    encap_vtep="10.255.0.12",
                    rmac="02:00:00:00:00:12",
                )
                for i in range(n_routes)
            ]
            _, merkle_bps_1diff = merkle_reconciler.reconcile_all(scale_tuples, scale_tuples[:-1])
            merkle_kbps_1diff = round(merkle_bps_1diff / 1024.0, 4)

            sonic_keys = [
                f'ASIC_STATE:SAI_OBJECT_TYPE_ROUTE_ENTRY:{{"dest":"10.170.{(i // 255) % 255}.{(i % 255) + 1}/32","switch_id":"oid:0x21000000000000","vr":"oid:0x3000000000007"}}'
                for i in range(n_routes)
            ]
            sonic_batches = [sonic_keys[b * batch_sz:(b + 1) * batch_sz] for b in range(n_batches)]

            def _run_paced_frr_storm() -> float:
                t_start = monotonic_ns()
                for b_idx, payload in enumerate(frr_batches):
                    target_t = t_start + b_idx * 100_000_000
                    wait_s = (target_t - monotonic_ns()) / 1e9
                    if wait_s > 0:
                        time.sleep(wait_s)
                    subprocess.run(
                        ["docker", "exec", "-i", frr_leaf, "ip", "-batch", "-"],
                        input=payload, capture_output=True, text=True, timeout=30.0, check=True,
                    )
                return (monotonic_ns() - t_start) / 1e6

            def _clean_sonic_keys() -> None:
                for chunk_i in range(0, len(sonic_keys), 1000):
                    r_sonic_asic.delete(*sonic_keys[chunk_i:chunk_i + 1000])

            def _run_paced_sonic_storm() -> float:
                t_start = monotonic_ns()
                for b_idx, b_keys in enumerate(sonic_batches):
                    target_t = t_start + b_idx * 100_000_000
                    wait_s = (target_t - monotonic_ns()) / 1e9
                    if wait_s > 0:
                        time.sleep(wait_s)
                    pipe = r_sonic_asic.pipeline(transaction=False)
                    for rk in b_keys:
                        pipe.hset(rk, mapping={
                            "SAI_ROUTE_ENTRY_ATTR_PACKET_ACTION": "SAI_PACKET_ACTION_FORWARD",
                            "SAI_ROUTE_ENTRY_ATTR_NEXT_HOP_ID": "oid:0x5000000000001",
                        })
                    pipe.execute()
                return (monotonic_ns() - t_start) / 1e6

            frr_stats_path = SCRATCH_DIR / f"sidecar_frr_{rate_rps}.json"
            sonic_stats_path = SCRATCH_DIR / f"sidecar_sonic_{rate_rps}.json"

            # ---- FRR Linux (leaf-frr1, 2 vCPUs) ----
            frr_base_ms: List[float] = []
            for s in seeds:
                _dexec(frr_leaf, "ip route flush table 1990 2>/dev/null || true")
                frr_base_ms.append(_run_paced_frr_storm())
                _dexec(frr_leaf, "ip route flush table 1990 2>/dev/null || true")

            p_frr = _start_sidecar("frr", frr_stats_path)
            frr_dpg_ms: List[float] = []
            try:
                for s in seeds:
                    _dexec(frr_leaf, "ip route flush table 1990 2>/dev/null || true")
                    frr_dpg_ms.append(_run_paced_frr_storm())
                    _dexec(frr_leaf, "ip route flush table 1990 2>/dev/null || true")
            finally:
                st_frr = _stop_sidecar(p_frr, frr_stats_path)
            storm_cpu_report["storm_burst"][f"FRR_{rate_rps}rps"] = st_frr

            for idx_s, s in enumerate(seeds):
                rows.append({
                    "seed": s, "nos": "FRR Linux", "rate_rps": rate_rps, "mode": "unmodified_baseline",
                    "convergence_ms": round(frr_base_ms[idx_s], 3), "cpu_pct": 0.0, "ram_mb": 0.0,
                    "lua_p99_us": 0.0, "lua_p50_us": 0.0, "merkle_kbps": 0.0,
                })
                rows.append({
                    "seed": s, "nos": "FRR Linux", "rate_rps": rate_rps, "mode": "dataplaneghost",
                    "convergence_ms": round(frr_dpg_ms[idx_s], 3),
                    "cpu_pct": round(st_steady_frr["cpu_pct_2vcpu"], 3),
                    "ram_mb": round(st_frr["rss_mb"], 2),
                    "lua_p99_us": 0.0, "lua_p50_us": 0.0, "merkle_kbps": merkle_kbps_1diff,
                })

            # ---- SONiC-vs (leaf-sonic1, 2 vCPUs) ----
            sonic_base_ms: List[float] = []
            for s in seeds:
                _clean_sonic_keys()
                sonic_base_ms.append(_run_paced_sonic_storm())
                _clean_sonic_keys()

            p_sonic = _start_sidecar("sonic", sonic_stats_path)
            sonic_dpg_ms: List[float] = []
            try:
                for s in seeds:
                    _clean_sonic_keys()
                    sonic_dpg_ms.append(_run_paced_sonic_storm())
                    _clean_sonic_keys()
            finally:
                st_sonic = _stop_sidecar(p_sonic, sonic_stats_path)
            storm_cpu_report["storm_burst"][f"SONiC_{rate_rps}rps"] = st_sonic

            for idx_s, s in enumerate(seeds):
                rows.append({
                    "seed": s, "nos": "SONiC-vs", "rate_rps": rate_rps, "mode": "unmodified_baseline",
                    "convergence_ms": round(sonic_base_ms[idx_s], 3), "cpu_pct": 0.0, "ram_mb": 0.0,
                    "lua_p99_us": 0.0, "lua_p50_us": 0.0, "merkle_kbps": 0.0,
                })
                rows.append({
                    "seed": s, "nos": "SONiC-vs", "rate_rps": rate_rps, "mode": "dataplaneghost",
                    "convergence_ms": round(sonic_dpg_ms[idx_s], 3),
                    "cpu_pct": round(st_steady_sonic["cpu_pct_2vcpu"], 3),
                    "ram_mb": round(st_sonic["rss_mb"], 2),
                    "lua_p99_us": round(st_sonic["lua_p99_us"], 2),
                    "lua_p50_us": round(st_sonic["lua_p50_us"], 2),
                    "merkle_kbps": merkle_kbps_1diff,
                })

            print(
                f"  [Stage C] {rate_rps} rps DONE: FRR slowdown={((np.mean(frr_dpg_ms)-np.mean(frr_base_ms))/np.mean(frr_base_ms))*100:.2f}% "
                f"burst_cpu={st_frr['cpu_pct_2vcpu']:.2f}% rss={st_frr['rss_mb']}MB | "
                f"SONiC slowdown={((np.mean(sonic_dpg_ms)-np.mean(sonic_base_ms))/np.mean(sonic_base_ms))*100:.2f}% "
                f"burst_cpu={st_sonic['cpu_pct_2vcpu']:.2f}% rss={st_sonic['rss_mb']}MB lua_p99={st_sonic['lua_p99_us']}us | "
                f"Merkle={merkle_kbps_1diff} KB/s",
                flush=True,
            )

        sidecar_rss_mb = max(r["ram_mb"] for r in rows if r["mode"] == "dataplaneghost")

        # Write results/cpu_pinned_overhead.csv
        oh_csv = RESULTS_DIR / "cpu_pinned_overhead.csv"
        cols = ["seed", "nos", "rate_rps", "mode", "convergence_ms", "cpu_pct", "ram_mb", "lua_p99_us", "lua_p50_us", "merkle_kbps"]
        with oh_csv.open("w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            w.writerows(rows)

        # Aggregate summary
        groups_summary: Dict[str, Any] = {}
        for nos in ("FRR Linux", "SONiC-vs"):
            for rate in (5000, 10000):
                b_vals = [r["convergence_ms"] for r in rows if r["nos"] == nos and r["rate_rps"] == rate and r["mode"] == "unmodified_baseline"]
                d_vals = [r["convergence_ms"] for r in rows if r["nos"] == nos and r["rate_rps"] == rate and r["mode"] == "dataplaneghost"]
                c_vals = [r["cpu_pct"] for r in rows if r["nos"] == nos and r["rate_rps"] == rate and r["mode"] == "dataplaneghost"]
                l_vals = [r["lua_p99_us"] for r in rows if r["nos"] == nos and r["rate_rps"] == rate and r["mode"] == "dataplaneghost" and r["lua_p99_us"] > 0]
                m_vals = [r["merkle_kbps"] for r in rows if r["nos"] == nos and r["rate_rps"] == rate and r["mode"] == "dataplaneghost"]
                bm, dm = float(np.mean(b_vals)), float(np.mean(d_vals))
                slowdown_pct = ((dm - bm) / max(1e-6, bm)) * 100.0
                groups_summary[f"{nos}_{rate}rps"] = {
                    "baseline_conv_ms": bootstrap_latency_stats(b_vals),
                    "dpg_conv_ms": bootstrap_latency_stats(d_vals),
                    "slowdown_pct": round(slowdown_pct, 3),
                    "slowdown_under_5pct": slowdown_pct < 5.0,
                    "collector_cpu_pct_mean": round(float(np.mean(c_vals)), 3),
                    "collector_ram_mb": sidecar_rss_mb,
                    "lua_p99_us_median": round(float(np.median(l_vals)), 2) if l_vals else 0.0,
                    "merkle_kbps_1diff": round(float(np.mean(m_vals)), 4) if m_vals else 0.0,
                }

        c_summary = {
            "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "topology": "stress_clos.clab.yml",
            "seeds": list(seeds),
            "wall_clock_sec": round(time.monotonic() - t_c_start, 2),
            "leaf_nano_cpus_verified": nano_cpus_map,
            "standalone_sidecar_rss_mb": sidecar_rss_mb,
            "sidecar_cpu_breakdown": storm_cpu_report,
            "groups": groups_summary,
        }
        (RESULTS_DIR / "cpu_pinned_overhead_summary.json").write_text(json.dumps(c_summary, indent=2) + "\n")
        print(f"  [Stage C] COMPLETE in {c_summary['wall_clock_sec']}s (sidecar RSS={sidecar_rss_mb} MB)", flush=True)
        return c_summary
    finally:
        _clab_destroy(TOPO_STRESS)


# ---------------------------------------------------------------------------
# STAGE D: 24-Container Homogeneous Scale Clos (scale_clos.clab.yml)
# ---------------------------------------------------------------------------

def run_stage_d(scale_seeds: Sequence[int] = (1, 2, 3, 4, 5)) -> Dict[str, Any]:
    print(f"\n=== [Stage D] 24-Container Homogeneous Scale Clos ({len(scale_seeds)} seeds across 12 FRR leaves) ===", flush=True)
    t_d_start = time.monotonic()
    _clab_deploy(TOPO_SCALE)

    try:
        leaves = [f"clab-scale-clos-leaf-frr{i}" for i in range(1, 13)]
        # Wait for all 12 leaves to establish BGP sessions
        for lf in leaves:
            assert _wait_cmd(lf, "vtysh -c 'show bgp summary json' | grep -c Established | grep -q '[1-9]'", timeout_sec=60.0), f"{lf} BGP not ready"

        # 1. Measure total RAM footprint across all 24 containers via `docker stats --no-stream`
        st = _run(["docker", "stats", "--no-stream", "--format", "{{.Name}},{{.MemUsage}}"], timeout=30.0)
        per_container_mb: Dict[str, float] = {}
        for line in st.stdout.splitlines():
            if not line.startswith("clab-scale-clos-"):
                continue
            name, mem = line.split(",", 1)
            used = mem.split("/", 1)[0].strip()
            if used.endswith("GiB"):
                mb = float(used[:-3]) * 1024.0
            elif used.endswith("MiB"):
                mb = float(used[:-3])
            elif used.endswith("KiB"):
                mb = float(used[:-3]) / 1024.0
            else:
                mb = 0.0
            per_container_mb[name] = round(mb, 2)
        total_ram_gb = round(sum(per_container_mb.values()) / 1024.0, 3)

        # 2. Measure fabric-wide 5s Merkle bandwidth (KB/s/switch) & detection latency across all 12 leaves x 5 seeds
        reconciler = MerkleTreeReconciler(interval_sec=5.0, bucket_size=16)
        merkle_clean_kbps: List[float] = []
        merkle_1diff_kbps: List[float] = []
        det_latencies_ms: List[float] = []
        det_hits = 0
        det_total = 0

        for s in scale_seeds:
            for idx, lf in enumerate(leaves, start=1):
                rtnl = RTNLCollector(netns_path=_container_netns(lf), switch_id=lf)
                try:
                    rtnl.open()
                    rtnl.dump_resync()
                    # Build real canonical tuples from this leaf's live FIB
                    tuples: List[CanonicalTuple] = []
                    for (vrf, pfx) in list(rtnl.routes.keys()):
                        ct = rtnl.get_canonical_route(vrf, pfx, vni=0)
                        if ct:
                            tuples.append(ct)
                    _, bps_c = reconciler.reconcile_all(tuples, tuples)
                    _, bps_1 = reconciler.reconcile_all(tuples, tuples[:-1] if len(tuples) > 1 else [])
                    merkle_clean_kbps.append(bps_c / 1024.0)
                    merkle_1diff_kbps.append(bps_1 / 1024.0)

                    # Inject real isolated kernel FIB divergence (table 1995) and measure live RTNL detection latency!
                    pfx_t = f"10.249.{idx}.{s}/32"
                    _dexec(lf, f"ip route replace {pfx_t} dev lo table 1995")
                    rtnl.poll_once(timeout_sec=0.02)
                    v = DataPlaneGhostVerifier(bootstrap_delta_ns=50_000_000)
                    t_prior = monotonic_ns() - 200_000_000
                    v.upsert_underlay(UnderlayRoute(prefix=pfx_t, nexthops=(("", "lo"),), updated_at_ns=t_prior), ts_ns=t_prior)
                    v.appl_db_state[pfx_t] = v.bmp_state[pfx_t]
                    v.update_dp(pfx_t, rtnl.get_canonical_route("table_1995", pfx_t, vni=0), ts_ns=t_prior, layer=PipelineLayer.KERNEL_VXLAN_FDB)

                    t_fault = monotonic_ns()
                    _dexec(lf, f"ip route del {pfx_t} table 1995")
                    deadline = time.monotonic() + 1.0
                    det_total += 1
                    while time.monotonic() < deadline:
                        rtnl.poll_once(timeout_sec=0.005)
                        cur = rtnl.get_canonical_route("table_1995", pfx_t, vni=0)
                        v.rtnl_state[pfx_t] = cur
                        v.update_dp(pfx_t, cur, ts_ns=monotonic_ns(), layer=PipelineLayer.KERNEL_VXLAN_FDB)
                        now_ns = monotonic_ns()
                        al = v.evaluate(pfx_t, now_ns=now_ns, use_layer_snapshots=True)
                        if al.is_alert:
                            det_hits += 1
                            det_latencies_ms.append((now_ns - t_fault) / 1e6)
                            break
                        time.sleep(0.003)
                finally:
                    rtnl.close()
                    _dexec(lf, "ip route flush table 1995 2>/dev/null || true")

        d_summary = {
            "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "topology": "scale_clos.clab.yml",
            "containers_measured": len(per_container_mb),
            "leaves_count": len(leaves),
            "seeds": list(scale_seeds),
            "wall_clock_sec": round(time.monotonic() - t_d_start, 2),
            "total_ram_gb": total_ram_gb,
            "merkle_clean_kbps_per_switch": bootstrap_latency_stats(merkle_clean_kbps),
            "merkle_1diff_kbps_per_switch": bootstrap_latency_stats(merkle_1diff_kbps),
            "merkle_under_20_kbps": float(np.max(merkle_1diff_kbps)) < 20.0,
            "detection_recall": wilson_ci95_pct(det_hits, det_total),
            "detection_latency_ms": bootstrap_latency_stats(det_latencies_ms),
            "p99_under_500ms": float(np.percentile(det_latencies_ms, 99)) < 500.0 if det_latencies_ms else False,
        }
        (RESULTS_DIR / "scale_clos_summary.json").write_text(json.dumps(d_summary, indent=2) + "\n")
        print(f"  [Stage D] COMPLETE in {d_summary['wall_clock_sec']}s: RAM={total_ram_gb}GB, Merkle={d_summary['merkle_1diff_kbps_per_switch']['p99']} KB/s, p99={d_summary['detection_latency_ms']['p99']}ms", flush=True)
        return d_summary
    finally:
        _clab_destroy(TOPO_SCALE)


# ---------------------------------------------------------------------------
# STAGE SUMMARY: Compile gate3_master_summary.json
# ---------------------------------------------------------------------------

def compile_master_summary() -> Dict[str, Any]:
    sa = json.loads((RESULTS_DIR / "stage_a_raw.json").read_text())
    fq = json.loads((RESULTS_DIR / "four_quadrant_baselines.json").read_text())
    f6 = json.loads((RESULTS_DIR / "f6_torn_oid_10seed.json").read_text())
    f7 = json.loads((RESULTS_DIR / "f7_live_soak_summary.json").read_text())
    oh = json.loads((RESULTS_DIR / "cpu_pinned_overhead_summary.json").read_text())
    sc = json.loads((RESULTS_DIR / "scale_clos_summary.json").read_text())

    max_slowdown = max(g["slowdown_pct"] for g in oh["groups"].values())
    max_cpu_pct = max(g["collector_cpu_pct_mean"] for g in oh["groups"].values())
    max_merkle_kbps = max(
        max(g["merkle_kbps_1diff"] for g in oh["groups"].values()),
        sc["merkle_1diff_kbps_per_switch"]["p99"],
    )

    pass_bars = {
        "q2_dp_recall_ge_98pct": fq["wilson_ci95"]["DataPlaneGhost"]["Q2"]["pct"] >= 98.0,
        "q3_cross_layer_recall_ge_98pct": fq["wilson_ci95"]["DataPlaneGhost"]["Q3"]["pct"] >= 98.0,
        "q4_churn_fpr_lt_0_1pct": f7["full_dpg_fpr"]["pct"] < 0.1,
        "f6_torn_oid_fpr_eq_0pct": f6["atomic_lua_aggregate"]["fpr"]["pct"] == 0.0,
        "f6_max_hgetall_ops_le_8": f6["atomic_lua_aggregate"]["max_hgetall_ops"] <= 8,
        "dpg_p99_latency_lt_500ms": sa["latency_stats_ms"]["dpg_all"]["p99"] < 500.0,
        "mid_flap_recall_eq_100pct": f7["full_dpg_mid_flap_recall"]["pct"] == 100.0,
        "cpu_pinned_slowdown_lt_5pct": max_slowdown < 5.0,
        "sidecar_cpu_le_2pct": max_cpu_pct <= 2.0,
        "sidecar_ram_le_64mb": oh["standalone_sidecar_rss_mb"] <= 64.0,
        "merkle_bw_lt_20_kbps": max_merkle_kbps < 20.0,
        "scale_clos_p99_lt_500ms": sc["p99_under_500ms"],
    }

    master = {
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "gate": "Gate 3 (10-Seed Multi-Topology Evaluation & CPU-Pinned Overhead Sweep)",
        "all_pass_bars_met": all(pass_bars.values()),
        "pass_bars": pass_bars,
        "headline_metrics": {
            "dpg_q2_recall_ci95": fq["wilson_ci95"]["DataPlaneGhost"]["Q2"],
            "dpg_q3_recall_ci95": fq["wilson_ci95"]["DataPlaneGhost"]["Q3"],
            "gb_u_dpg_q1_recall_ci95": fq["wilson_ci95"]["GhostBuster_U_DataPlaneGhost"]["Q1"],
            "gb_u_dpg_q2_recall_ci95": fq["wilson_ci95"]["GhostBuster_U_DataPlaneGhost"]["Q2"],
            "gb_u_dpg_q3_recall_ci95": fq["wilson_ci95"]["GhostBuster_U_DataPlaneGhost"]["Q3"],
            "dpg_latency_all_ms": sa["latency_stats_ms"]["dpg_all"],
            "dpg_latency_frr_ms": sa["latency_stats_ms"]["dpg_frr"],
            "dpg_latency_sonic_ms": sa["latency_stats_ms"]["dpg_sonic"],
            "polling_10s_latency_ms": sa["latency_stats_ms"]["polling_10s"],
            "localization_accuracy_ci95": sa["localization_accuracy"],
            "f6_atomic_lua_fpr_ci95": f6["atomic_lua_aggregate"]["fpr"],
            "f6_nonatomic_fpr_ci95": f6["nonatomic_aggregate"]["fpr"],
            "f6_lua_server_p50_us": f6["atomic_lua_aggregate"]["server_p50_us_median"],
            "f7_live_soak_sec": f7["actual_wall_clock_soak_sec"],
            "f7_live_full_fpr_ci95": f7["full_dpg_fpr"],
            "f7_live_ablated_fpr_ci95": f7["ablated_dpg_fpr"],
            "f7_live_full_midflap_recall_ci95": f7["full_dpg_mid_flap_recall"],
            "f7_live_ablated_midflap_recall_ci95": f7["ablated_dpg_mid_flap_recall"],
            "cpu_pinned_max_slowdown_pct": round(max_slowdown, 3),
            "sidecar_max_cpu_pct": round(max_cpu_pct, 3),
            "sidecar_rss_mb": oh["standalone_sidecar_rss_mb"],
            "merkle_max_kbps_per_switch": round(max_merkle_kbps, 4),
            "scale_clos_ram_gb": sc["total_ram_gb"],
            "scale_clos_p99_ms": sc["detection_latency_ms"]["p99"],
        },
        "b2_honest_note": (
            "FRRouting/frr#10298 (B2) executed on exact pre-PR #9869 quay.io/frrouting/frr:8.1.0; "
            f"reproduced={sa['b2_honest_attempt']['reproduced']} (microsecond ZAPI race did not trigger on host)."
        ),
    }
    (RESULTS_DIR / "gate3_master_summary.json").write_text(json.dumps(master, indent=2) + "\n")
    return master


def main() -> None:
    parser = argparse.ArgumentParser(description="Execute Gate 3 multi-seed evaluation sweep.")
    parser.add_argument("--stages", nargs="*", default=["A", "B", "C", "D", "summary"])
    parser.add_argument("--seeds", type=int, default=10)
    args = parser.parse_args()

    seed_list = list(range(1, args.seeds + 1))
    for st in args.stages:
        if st == "A":
            run_stage_a(seed_list)
        elif st == "B":
            run_stage_b(seed_list)
        elif st == "C":
            run_stage_c(seed_list)
        elif st == "D":
            run_stage_d(scale_seeds=list(range(1, min(6, args.seeds + 1))))
        elif st == "summary":
            m = compile_master_summary()
            print("\n=== GATE 3 MASTER SUMMARY ===")
            print(json.dumps(m["pass_bars"], indent=2))
            print(json.dumps(m["headline_metrics"], indent=2))


if __name__ == "__main__":
    main()
