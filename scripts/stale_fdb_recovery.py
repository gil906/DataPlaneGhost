#!/usr/bin/env python3
"""Does delivery resume once the silent host of stale_fdb_traffic.py speaks?

Run after (not alongside) stale_fdb_traffic.py. Each repetition sets up the
leftover entry, counts delivery, lets the host send one ARP request, and counts
again.

    python scripts/stale_fdb_recovery.py --reps 5
"""
import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from benchmarks.v5.lab import dexec, host  # noqa: E402
from scripts.repro_stale_fdb import add, observe, remove  # noqa: E402
from scripts.stale_fdb_traffic import (FRAMES, OBS, REMOTE, SILENT, T,  # noqa: E402
                                       send_and_count, silent_attach)


def run(rep: int) -> dict:
    mac = f"02:ce:00:00:{rep:02x}:01"
    ip = f"10.10{T}.0.{240 + rep}"
    tag = bytes.fromhex(mac.replace(":", ""))
    rec = {"rep": rep, "mac": mac}
    try:
        add(REMOTE, mac, ip)
        time.sleep(6)
        remove(REMOTE, mac, ip)
        add(OBS, mac, ip)
        time.sleep(6)
        remove(OBS, mac, ip)
        time.sleep(10)
        silent_attach(mac)
        time.sleep(3)
        rec["silent"] = send_and_count(mac, tag + b"A")
        dexec(host(SILENT), f"ip addr add {ip}/24 dev rp0 && arping -q -c 1 -I rp0 -s {ip} 10.10{T}.0.1",
              check=False)
        time.sleep(3)
        rec["state_after_speaking"] = observe(mac)
        rec["after_speaking"] = send_and_count(mac, tag + b"B")
    finally:
        dexec(host(SILENT), "ip link del rp0", check=False)
    time.sleep(2)
    return rec


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=5)
    ap.add_argument("--out", default="results/stale_fdb_recovery.json")
    args = ap.parse_args()
    runs = []
    for rep in range(args.reps):
        r = run(rep)
        runs.append(r)
        print(rep, "silent:", r["silent"]["delivered"], "after_speaking:", r["after_speaking"]["delivered"],
              sorted(r["after_speaking"]["outer_vteps"]), flush=True)
        Path(args.out).write_text(json.dumps({"frames": FRAMES, "runs": runs}, indent=1))


if __name__ == "__main__":
    main()
