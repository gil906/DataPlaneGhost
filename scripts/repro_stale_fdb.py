#!/usr/bin/env python3
"""Controlled reproduction of the leftover remote FDB entries seen during churn.

Observer: leaf-frr4.  Scenarios (same host-side steps the churn harness uses):
  move_local : MAC on host2 (remote) -> removed there and added on host4 (local
               on the observer) -> removed from host4
  remote_only: MAC on host2 (remote) -> removed there (control)
After each step the observer's FDB, zebra and bgpd views are recorded, and
`bridge monitor fdb` logs every FDB add/delete for that MAC.  No daemon needed.

    python scripts/repro_stale_fdb.py --reps 5 --out results/stale_fdb_repro.json
"""
import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from benchmarks.v5.lab import dexec, host, leaf, nsip, pid, vtysh  # noqa: E402

OBS, REMOTE, T = 4, 2, 1


def add(h: int, mac: str, ip: str) -> None:
    dexec(host(h), f"ip link add link eth1.10{T} name rp0 address {mac} type macvlan mode bridge && "
                   f"ip addr add {ip}/24 dev rp0 && ip link set rp0 up && "
                   f"arping -q -c 2 -I rp0 -s {ip} 10.10{T}.0.1", check=False)


def remove(h: int, mac: str, ip: str) -> None:
    dexec(host(h), "ip link del rp0", check=False)
    nsip(leaf(h), "fdb", "del", mac, "dev", f"eth5.10{T}", "master", tool="bridge", check=False)
    nsip(leaf(h), "neigh", "del", ip, "dev", f"br10{T}", check=False)


def observe(mac: str) -> dict:
    c = leaf(OBS)
    fdb = nsip(c, "fdb", "show", tool="bridge", check=False)
    return {"fdb": [l.strip() for l in fdb.splitlines() if mac in l],
            "bridge_get": nsip(c, "fdb", "get", mac, "br", f"br10{T}", tool="bridge", check=False).strip(),
            "zebra": [l.strip() for l in vtysh(c, f"show evpn mac vni 100{T}", check=False).splitlines() if mac in l],
            "bgp_type2_lines": vtysh(c, "show bgp l2vpn evpn route type macip", check=False).count(mac)}


def run(scenario: str, rep: int) -> dict:
    mac = f"02:cc:00:00:{rep:02x}:{1 if scenario == 'move_local' else 2:02x}"
    ip = f"10.10{T}.0.{220 + rep + (0 if scenario == 'move_local' else 20)}"
    mon = subprocess.Popen(["nsenter", "-t", str(pid(leaf(OBS))), "-n", "stdbuf", "-oL", "bridge", "monitor", "fdb"],
                           stdout=subprocess.PIPE, text=True)
    rec = {"scenario": scenario, "rep": rep, "mac": mac, "steps": {}}
    try:
        add(REMOTE, mac, ip)
        time.sleep(6)
        rec["steps"]["remote_learned"] = observe(mac)
        remove(REMOTE, mac, ip)
        if scenario == "move_local":
            add(OBS, mac, ip)
            time.sleep(6)
            rec["steps"]["now_local"] = observe(mac)
            remove(OBS, mac, ip)
        time.sleep(10)
        rec["steps"]["after_removal"] = observe(mac)
    finally:
        mon.terminate()
        out = mon.communicate(timeout=10)[0]
    rec["monitor"] = [l.strip() for l in out.splitlines() if mac in l]
    final = rec["steps"]["after_removal"]
    rec["residue"] = any(f"dev vxlan100{T} " in l for l in final["fdb"]) and final["bgp_type2_lines"] == 0
    return rec


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=5)
    ap.add_argument("--out", default="results/stale_fdb_repro.json")
    args = ap.parse_args()
    runs = []
    for rep in range(args.reps):
        for scenario in ("move_local", "remote_only"):
            r = run(scenario, rep)
            runs.append(r)
            print(scenario, rep, "residue=", r["residue"], r["steps"]["after_removal"]["fdb"], flush=True)
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).write_text(json.dumps({"observer": leaf(OBS), "runs": runs}, indent=1))


if __name__ == "__main__":
    main()
