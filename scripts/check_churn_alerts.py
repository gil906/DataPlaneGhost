#!/usr/bin/env python3
"""Ground truth for FDB keys that any detector reported during churn (read-only).

Collects every FRR-leaf FDB key reported by the daemon (all variants, both modes)
or by any poller, and records the current kernel / zebra / bgpd view of that MAC.
`bridge_get` is the bridge's own untagged lookup: it shows whether a leftover entry
would actually be used for forwarding. Run before the churn hosts are removed.

    python scripts/check_churn_alerts.py results/v6/churn results/v6/churn/alert_checks.json
"""
import json
import subprocess
import sys
import time
from pathlib import Path


def run(*args) -> str:
    p = subprocess.run(args, capture_output=True, text=True, timeout=30)
    return (p.stdout + p.stderr).strip()


def lines(path: Path) -> list:
    out = []
    for line in path.read_text().splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:
            pass
    return out


def reported(run_dir: Path) -> dict:
    """(leaf, key) -> detectors that reported it."""
    found: dict = {}
    for sub in ("daemon", "daemon_full"):
        for f in (run_dir / sub).glob("*.alerts.jsonl"):
            leaf, variant = f.name.split(".")[:2]
            for a in lines(f):
                if a["kind"] == "ALERT" and a["key"][0] == "fdb":
                    found.setdefault((leaf, json.dumps(a["key"])), set()).add(f"{sub}:{variant}")
    for d in run_dir.glob("poller_p*"):
        for f in d.glob("leaf-*.jsonl"):
            for r in lines(f):
                for k in r.get("mismatch", []):
                    if k[0] == "fdb":
                        found.setdefault((f.stem, json.dumps(k)), set()).add(d.name)
    return found


def main(run_dir: str, out: str) -> None:
    checks = []
    for (leaf_name, key), who in sorted(reported(Path(run_dir)).items()):
        if not leaf_name.startswith("leaf-frr"):
            continue
        leaf, (_kind, vni, mac) = f"clab-dpg5-{leaf_name}", json.loads(key)
        bridge = f"br{vni - 900}"  # L2VNI 1001 <-> br101
        pid = run("docker", "inspect", "-f", "{{.State.Pid}}", leaf)
        fdb = run("nsenter", "-t", pid, "-n", "bridge", "fdb", "show")
        checks.append({
            "leaf": leaf_name, "key": json.loads(key), "reported_by": sorted(who), "checked_wall": time.time(),
            "fdb_entries": [l for l in fdb.splitlines() if mac in l],
            "bridge_get": run("nsenter", "-t", pid, "-n", "bridge", "fdb", "get", mac, "br", bridge),
            "zebra_mac": [l for l in run("docker", "exec", leaf, "vtysh", "-c",
                                         f"show evpn mac vni {vni}").splitlines() if mac in l],
            "bgp_type2_lines": run("docker", "exec", leaf, "vtysh", "-c",
                                   "show bgp l2vpn evpn route type macip").count(mac)})
    Path(out).write_text(json.dumps(checks, indent=1))
    print(len(checks), "reported FDB keys checked;",
          sum(c["bgp_type2_lines"] == 0 and bool(c["fdb_entries"]) for c in checks),
          "hold entries for a MAC BGP does not advertise")


if __name__ == "__main__":
    main(*sys.argv[1:3])
