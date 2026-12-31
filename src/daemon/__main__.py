"""Integrated DataPlaneGhost verifier daemon.

    python -m src.daemon --lab dpg5 --all --out results/run1
    python -m src.daemon --leaf clab-dpg5-leaf-frr1 --out results/run1

One process per leaf (sidecar model). Inputs are only bgpd (Loc-RIB over its vty
socket; BMP as change trigger) and the leaf's data plane (RTNETLINK or ASIC_DB).
Alerts go to <out>/<leaf>.<engine>.alerts.jsonl.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import signal
import subprocess
import sys
import time

from .engine import Engine
from .service import BMP_PORT, MODES, LeafDaemon

VARIANTS = {
    "full": dict(history=True, liveness=True),
    "no_history": dict(history=False, liveness=True),
    "no_liveness": dict(history=True, liveness=False),
    "fast": dict(history=False, liveness=True, debounce=0.1),
}


def leaves_of(lab: str) -> list:
    out = subprocess.run(["docker", "ps", "--format", "{{.Names}}", "--filter", f"name=clab-{lab}-leaf-"],
                         check=True, capture_output=True, text=True).stdout.split()
    return sorted(out)


def main() -> None:
    ap = argparse.ArgumentParser(prog="python -m src.daemon", description=__doc__.split("\n")[0])
    ap.add_argument("--lab", default="dpg5")
    ap.add_argument("--leaf", action="append", default=[], help="container name (repeatable)")
    ap.add_argument("--all", action="store_true", help="every leaf of --lab")
    ap.add_argument("--out", required=True, type=pathlib.Path)
    ap.add_argument("--window", type=float, default=1.0, help="settle window W (s)")
    ap.add_argument("--debounce", type=float, default=0.5, help="confirmation delay D (s)")
    ap.add_argument("--t-empty", type=float, default=3.0, help="liveness bound T (s)")
    ap.add_argument("--mode", choices=MODES, default="incremental", help="see service.LeafDaemon")
    ap.add_argument("--resync", type=float, default=None,
                    help="periodic control+data re-read (s); default 2 (full) or 30 (incremental)")
    ap.add_argument("--control-budget", type=float, default=0.25,
                    help="max share of wall time for bgpd reads (incremental)")
    ap.add_argument("--coalesce", type=float, default=0.02, help="event coalescing delay (s)")
    ap.add_argument("--min-control-interval", type=float, default=None,
                    help="min gap between bgpd reads (s); default 0.1 (full) or 0.5 (incremental)")
    ap.add_argument("--variants", default="full", help="comma list of " + ",".join(VARIANTS))
    ap.add_argument("--trace", action="store_true", help="log expected/observed deltas")
    ap.add_argument("--bmp-port", type=int, default=BMP_PORT, help="port bgpd's BMP client connects to")
    args = ap.parse_args()

    leaves = args.leaf or (leaves_of(args.lab) if args.all else [])
    if not leaves:
        ap.error("no leaves: use --leaf or --all")
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "daemon_params.json").write_text(json.dumps(
        {k: str(v) if isinstance(v, pathlib.Path) else v for k, v in vars(args).items()}, indent=1))

    if len(leaves) == 1:
        engines = [Engine(args.window, VARIANTS[v].get("debounce", args.debounce), args.t_empty, name=v,
                          history=VARIANTS[v]["history"], liveness=VARIANTS[v]["liveness"])
                   for v in args.variants.split(",")]
        LeafDaemon(leaves[0], args.out, engines, args.coalesce, args.resync,
                   args.min_control_interval, port=args.bmp_port, trace=args.trace, mode=args.mode,
                   control_budget=args.control_budget).run()
        return

    base = [sys.executable, "-m", "src.daemon", "--out", str(args.out), "--window", str(args.window),
            "--debounce", str(args.debounce), "--t-empty", str(args.t_empty), "--mode", args.mode,
            "--control-budget", str(args.control_budget), "--bmp-port", str(args.bmp_port),
            "--coalesce", str(args.coalesce),
            "--variants", args.variants] + (["--resync", str(args.resync)] if args.resync else []) + (
            ["--min-control-interval", str(args.min_control_interval)] if args.min_control_interval else []) + (
            ["--trace"] if args.trace else [])
    children = [subprocess.Popen(base + ["--leaf", leaf]) for leaf in leaves]
    (args.out / "daemon_pids.json").write_text(json.dumps({l: c.pid for l, c in zip(leaves, children)}))
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    signal.signal(signal.SIGINT, lambda *_: stop.append(1))
    while not stop and all(c.poll() is None for c in children):
        time.sleep(0.5)
    for c in children:
        c.terminate()
    for c in children:
        c.wait(timeout=20)


if __name__ == "__main__":
    main()
