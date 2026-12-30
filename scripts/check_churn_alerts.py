#!/usr/bin/env python3
"""For every distinct FDB key alerted by the `full` daemon variant during churn, record the
current kernel / zebra / bgpd view of that MAC on the alerting FRR leaf (read-only).

`bridge_get` is the bridge's own untagged lookup: it shows whether a leftover entry
would actually be used for forwarding.

    python scripts/check_churn_alerts.py results/churn results/churn/alert_checks.json
"""
import json
import subprocess
import sys
import time
from pathlib import Path


def run(*args) -> str:
    p = subprocess.run(args, capture_output=True, text=True, timeout=30)
    return (p.stdout + p.stderr).strip()


def main(run_dir: str, out: str) -> None:
    alerts = []
    for f in Path(run_dir, "daemon").glob("*.full.alerts.jsonl"):
        alerts += [json.loads(l) for l in f.read_text().splitlines() if l.strip()]
    checks = []
    seen = set()
    for a in sorted(alerts, key=lambda x: x["t_mono"]):
        key = (a["leaf"], json.dumps(a["key"]))
        if a["kind"] != "ALERT" or a["key"][0] != "fdb" or not a["leaf"].startswith("leaf-frr") or key in seen:
            continue
        seen.add(key)
        leaf, (_kind, vni, mac) = f"clab-dpg5-{a['leaf']}", a["key"]
        bridge = f"br{vni - 900}"  # L2VNI 1001 <-> br101
        pid = run("docker", "inspect", "-f", "{{.State.Pid}}", leaf)
        fdb = run("nsenter", "-t", pid, "-n", "bridge", "fdb", "show")
        later = [c for c in alerts if c["kind"] == "CLEAR" and c["leaf"] == a["leaf"] and c["key"] == a["key"]
                 and c["t_mono"] > a["t_mono"]]
        checks.append({
            "leaf": a["leaf"], "key": a["key"], "reason": a["reason"], "expected": a["expected"],
            "observed": a["observed"], "cleared_before_check": bool(later), "checked_wall": time.time(),
            "fdb_entries": [l for l in fdb.splitlines() if mac in l],
            "bridge_get": run("nsenter", "-t", pid, "-n", "bridge", "fdb", "get", mac, "br", bridge),
            "zebra_mac": [l for l in run("docker", "exec", leaf, "vtysh", "-c",
                                         f"show evpn mac vni {vni}").splitlines() if mac in l],
            "bgp_type2_lines": run("docker", "exec", leaf, "vtysh", "-c",
                                   "show bgp l2vpn evpn route type macip").count(mac)})
    Path(out).write_text(json.dumps(checks, indent=1))
    print(len(checks), "alerted FDB keys checked")
    for c in checks:
        print(c["leaf"], c["key"], "cleared=", c["cleared_before_check"], "get=", c["bridge_get"][:50],
              "bgp=", c["bgp_type2_lines"], "entries=", len(c["fdb_entries"]))


if __name__ == "__main__":
    main(*sys.argv[1:3])
