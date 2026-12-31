#!/usr/bin/env python3
"""Redeploy the fabric and remove any boot-time FPM route gap before a campaign.

Some cold boots leave SONiC-vs leaves without routes that FRR reports installed
(results/v6/boot_study). A campaign must start from a consistent fabric, so
affected leaves get `supervisorctl restart fpmsyncd`, which makes zebra replay.
Every redeploy is logged to results/v6/redeploys.jsonl.

    python scripts/redeploy.py --label faults
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from boot_study import ROOT, SONIC, inspect_leaf, leaf, sh, short, dexec  # noqa: E402
from benchmarks.v5.lab import FRR  # noqa: E402


def gaps() -> tuple:
    """(missing routes per SONiC leaf, leaves that did not converge at all)."""
    missing, dead = {}, []
    for n in SONIC:
        rec = inspect_leaf(leaf(n))
        missing[short(n)] = rec["missing_from_appl"] + rec["missing_from_asic"]
    for n in FRR + SONIC:
        vnis = dexec(leaf(n), "vtysh -c 'show evpn vni json'", check=False, timeout=60)
        routes = dexec(leaf(n), "vtysh -c 'show bgp summary json'", check=False, timeout=60)
        if '"L2"' not in vnis or '"Established"' not in routes:
            dead.append(short(n))
    return missing, dead


def deploy() -> None:
    sh(["bash", str(ROOT / "scripts/fabric.sh"), "down"], check=False, timeout=600)
    sh(["bash", str(ROOT / "scripts/fabric.sh"), "up"], timeout=900)
    time.sleep(30)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", required=True)
    args = ap.parse_args()
    rec = {"label": args.label, "wall": time.time(), "attempts": [], "redeploys": 0}
    deploy()
    for _ in range(6):
        missing, dead = gaps()
        rec["attempts"].append({"missing": missing, "dead": dead})
        bad = [name for name, m in missing.items() if m]
        if dead:  # a leaf that never converged: start over
            rec["redeploys"] += 1
            deploy()
        elif bad:
            for name in bad:
                dexec(f"clab-dpg5-{name}", "supervisorctl restart fpmsyncd", check=False, timeout=60)
            time.sleep(30)
        else:
            break
    path = ROOT / "results/v6/redeploys.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a") as f:
        f.write(json.dumps(rec) + "\n")
    last = rec["attempts"][-1]
    remaining = {k: len(v) for k, v in last["missing"].items() if v} | ({"dead": last["dead"]} if last["dead"] else {})
    print(f"redeploy {args.label}: attempts={len(rec['attempts'])} remaining={remaining}")
    sys.exit(1 if remaining else 0)


if __name__ == "__main__":
    main()
