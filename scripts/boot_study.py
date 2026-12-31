#!/usr/bin/env python3
"""Cold-boot study: do SONiC-vs leaves lose routes while the fabric first converges?

Each cycle destroys and redeploys the fabric, waits for convergence, then on every
SONiC leaf compares zebra's installed BGP routes (vtysh, ground truth) with
APPL_DB and ASIC_DB, records the FPM connection counters, runs SONiC's own
route_check.py, and finally starts the verifier for `--watch` seconds and records
its alerts. Nothing is injected. Needs root.

    python scripts/boot_study.py --out results/boot_study --cycles 20
"""
from __future__ import annotations

import argparse
import json
import signal
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from benchmarks.v5.lab import ROOT, SONIC, asic_db, appl_db, dexec, leaf, short, sh  # noqa: E402
from benchmarks.v5.route_check_poller import check_once  # noqa: E402


def norm(prefix: str) -> str:
    return prefix if "/" in prefix else f"{prefix}/32"


def zebra_bgp_routes(container: str) -> dict:
    """(vrf, prefix) -> FRR's `offloaded` flag for every installed BGP route."""
    out = dexec(container, "vtysh -c 'show ip route vrf all json'", timeout=60)
    doc, routes = {}, {}
    decoder, i = json.JSONDecoder(), 0
    out = out.strip()
    while i < len(out):  # one JSON object per VRF
        obj, end = decoder.raw_decode(out, i)
        doc.update(obj) if all(isinstance(v, list) for v in obj.values()) else doc.update(
            {f"{vrf}|{p}": e for vrf, table in obj.items() for p, e in table.items()})
        i = end
        while i < len(out) and out[i].isspace():
            i += 1
    for key, entries in doc.items():
        for e in entries:
            if e.get("protocol") == "bgp" and e.get("selected") and e.get("installed"):
                vrf = e.get("vrfName", "default")
                routes[(vrf, e.get("prefix"))] = bool(e.get("offloaded"))
    return routes


def appl_routes(container: str) -> set:
    routes = set()
    for key in appl_db(container).scan_iter(match="ROUTE_TABLE:*", count=1000):
        rest = key.split(":", 1)[1]
        vrf, prefix = rest.split(":", 1) if rest.startswith("Vrf") else ("default", rest)
        if "." in prefix:
            routes.add((vrf, norm(prefix)))
    return routes


def asic_prefixes(container: str) -> dict:
    count: dict = {}
    for key in asic_db(container).scan_iter(match="ASIC_STATE:SAI_OBJECT_TYPE_ROUTE_ENTRY:*", count=1000):
        dest = json.loads(key.split(":", 2)[2]).get("dest", "")
        count[dest] = count.get(dest, 0) + 1
    return count


def inspect_leaf(container: str) -> dict:
    zebra = zebra_bgp_routes(container)
    appl = appl_routes(container)
    asic = asic_prefixes(container)
    missing_appl = sorted(set(zebra) - appl)
    per_prefix: dict = {}
    for _vrf, p in appl:
        per_prefix[p] = per_prefix.get(p, 0) + 1
    missing_asic = sorted(p for p, n in per_prefix.items() if asic.get(p, 0) < n)
    fpm = dexec(container, "vtysh -c 'show fpm counters json'", check=False)
    lost = dexec(container, "grep -c 'Connection lost, reconnecting' /var/log/syslog || true").strip()
    return {"zebra_bgp_routes": len(zebra), "missing_from_appl": missing_appl,
            "missing_frr_offloaded": [zebra[m] for m in missing_appl],
            "missing_from_asic": missing_asic, "fpm_counters": json.loads(fpm or "{}"),
            "fpm_connection_lost": int(lost or 0), "route_check": check_once(container)}


def watch(out: Path, seconds: float) -> dict:
    proc = subprocess.Popen([sys.executable, "-m", "src.daemon", "--all", "--out", str(out)], cwd=ROOT,
                            stdout=(out.parent / f"{out.name}.log").open("w"), stderr=subprocess.STDOUT)
    time.sleep(seconds)
    status = {f.name.split(".")[0]: json.loads(f.read_text()) for f in out.glob("*.status.json")}
    proc.send_signal(signal.SIGTERM)
    proc.wait(timeout=60)
    return {name: {"ready": s["ready"], "active": s["active"].get("full", [])} for name, s in status.items()}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--cycles", type=int, default=20)
    ap.add_argument("--watch", type=float, default=30.0)
    ap.add_argument("--settle", type=float, default=30.0, help="extra wait after fabric.sh up (90 s)")
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    raw = args.out / "cycles.jsonl"
    done = len(raw.read_text().splitlines()) if raw.exists() else 0
    for cycle in range(done, args.cycles):
        sh(["bash", str(ROOT / "scripts/fabric.sh"), "down"], check=False, timeout=600)
        t0 = time.time()
        sh(["bash", str(ROOT / "scripts/fabric.sh"), "up"], timeout=900)
        time.sleep(args.settle)
        rec = {"cycle": cycle, "deployed_wall": t0, "leaves": {}}
        for n in SONIC:
            try:
                rec["leaves"][short(n)] = inspect_leaf(leaf(n))
            except Exception as exc:
                rec["leaves"][short(n)] = {"error": repr(exc)}
        daemon_dir = args.out / f"daemon_{cycle:02d}"
        rec["daemon"] = watch(daemon_dir, args.watch)
        with raw.open("a") as f:
            f.write(json.dumps(rec) + "\n")
        gaps = {k: len(v.get("missing_from_appl", [])) for k, v in rec["leaves"].items()}
        alerts = {k: len(v["active"]) for k, v in rec["daemon"].items() if v["active"]}
        print(f"cycle {cycle + 1}/{args.cycles} missing={gaps} daemon_alerts={alerts}", flush=True)


if __name__ == "__main__":
    main()
