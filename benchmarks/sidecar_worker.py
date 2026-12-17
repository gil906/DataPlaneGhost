#!/usr/bin/env python3
"""Standalone DataPlaneGhost Sidecar Process for Stage C CPU-Pinned Overhead Benchmarking.

Runs in its own isolated OS process (zero Python GIL contention with route-storm injectors)
and writes JSON telemetry summary (real process CPU time, RSS MB, events processed, and
Redis Lua EVALSHA server-side latency percentiles) upon SIGTERM/SIGINT.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import signal
import sys
import time
from typing import List

import psutil
import redis

LAB_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(LAB_ROOT) not in sys.path:
    sys.path.insert(0, str(LAB_ROOT))

from src.rtnl_collector import RTNLCollector
from src.sonic_asic_collector import SonicAsicCollector


def _pct(vals: List[float], q: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = (q / 100.0) * (len(s) - 1)
    lo = int(idx)
    hi = min(len(s) - 1, lo + 1)
    frac = idx - lo
    return s[lo] + frac * (s[hi] - s[lo])


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["frr", "sonic"], required=True)
    parser.add_argument("--netns", default="")
    parser.add_argument("--redis-host", default="")
    parser.add_argument("--stats-file", required=True)
    args = parser.parse_args()

    stop = {"flag": False}

    def _on_stop(_sig, _frame) -> None:
        stop["flag"] = True

    signal.signal(signal.SIGTERM, _on_stop)
    signal.signal(signal.SIGINT, _on_stop)

    proc = psutil.Process(os.getpid())
    events = 0
    lua_srv_us: List[float] = []

    if args.mode == "frr":
        col = RTNLCollector(netns_path=args.netns, switch_id="stress-frr")
        col.open()
        # Baseline after init
        t_start = time.monotonic()
        cpu0 = proc.cpu_times()
        try:
            while not stop["flag"]:
                evts = col.poll_once(timeout_sec=0.02)
                events += len(evts)
        finally:
            cpu1 = proc.cpu_times()
            wall = max(1e-6, time.monotonic() - t_start)
            rss_mb = proc.memory_info().rss / (1024.0 * 1024.0)
            col.close()
    else:
        r_asic = redis.Redis(host=args.redis_host, port=6379, db=1, decode_responses=True, socket_timeout=5.0)
        r_cfg = redis.Redis(host=args.redis_host, port=6379, db=4, decode_responses=True, socket_timeout=5.0)
        col = SonicAsicCollector(r_asic, switch_id="stress-sonic")
        col.bootstrap_oid_maps(config_db_client=r_cfg)
        col.load_script()
        pubsub = col.create_pubsub()
        pubsub.get_message(timeout=0.05)

        t_start = time.monotonic()
        cpu0 = proc.cpu_times()
        try:
            while not stop["flag"]:
                msg = pubsub.get_message(timeout=0.02)
                if msg and msg.get("type") == "pmessage":
                    events += 1
                    # Sample single-key 4-hop Lua resolution on route updates (rate-capped to steady monitoring)
                    if events % 200 == 1:
                        ch = str(msg.get("channel", ""))
                        rk = ch.split("__:", 1)[1] if "__:" in ch else ch
                        if "SAI_OBJECT_TYPE_ROUTE_ENTRY" in rk:
                            res = col.read_key_atomic(rk)
                            lua_srv_us.append(res.server_latency_us)
        finally:
            cpu1 = proc.cpu_times()
            wall = max(1e-6, time.monotonic() - t_start)
            rss_mb = proc.memory_info().rss / (1024.0 * 1024.0)
            pubsub.close()

    cpu_s = (cpu1.user - cpu0.user) + (cpu1.system - cpu0.system)
    # Percentage of 2-vCPU leaf capacity (2.0 CPU-seconds per wall-second)
    cpu_pct_2vcpu = 100.0 * (cpu_s / wall) / 2.0
    out = {
        "mode": args.mode,
        "wall_sec": round(wall, 4),
        "cpu_sec": round(cpu_s, 4),
        "cpu_pct_2vcpu": round(cpu_pct_2vcpu, 4),
        "rss_mb": round(rss_mb, 2),
        "events": events,
        "lua_samples": len(lua_srv_us),
        "lua_p50_us": round(_pct(lua_srv_us, 50.0), 2) if lua_srv_us else 0.0,
        "lua_p99_us": round(_pct(lua_srv_us, 99.0), 2) if lua_srv_us else 0.0,
    }
    pathlib.Path(args.stats_file).write_text(json.dumps(out) + "\n")


if __name__ == "__main__":
    main()
