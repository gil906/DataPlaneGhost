#!/usr/bin/env python3
"""Evidence capture and cleanup for leftover (orphan) MAC FDB entries.

    python scripts/stale_fdb.py snapshot <dir> [daemon-run-dir]   # read-only evidence
    python scripts/stale_fdb.py cleanup <report.json>             # delete leftover vxlan FDB entries

Cleanup deletes only (vni, mac) keys that a one-shot snapshot comparison (poller
code) reports as observed-but-not-expected on an FRR leaf, then re-checks all
eight leaves and records what is left.  Used so that later experiments start from
an alert-free lab; it is not part of any measurement.
"""
import json
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from benchmarks.v5.lab import FRR, SONIC, asic_db, leaf, nsip, short, vtysh  # noqa: E402
from benchmarks.v5.poller import Target  # noqa: E402


def snapshot(out: str, daemon_run: str = "") -> None:
    d = Path(out)
    d.mkdir(parents=True, exist_ok=True)
    for n in FRR:
        c = leaf(n)
        text = [f"# taken {time.strftime('%F %T', time.gmtime())} UTC"]
        for args in (("fdb", "show"), ("-d", "-s", "fdb", "show")):
            text += [f"## bridge {' '.join(args)}", nsip(c, *args, tool="bridge", check=False)]
        text += ["## ip -d link show", nsip(c, "-d", "link", "show", check=False)]
        for cmd in ("show evpn mac vni all", "show evpn arp-cache vni all", "show bgp l2vpn evpn route type macip"):
            text += [f"## vtysh {cmd}", vtysh(c, cmd, check=False)]
        (d / f"{short(n)}.txt").write_text("\n".join(text))
    for n in SONIC:
        db = asic_db(leaf(n))
        fdb = {k: db.hgetall(k) for k in db.scan_iter(match="ASIC_STATE:SAI_OBJECT_TYPE_FDB_ENTRY:*", count=2000)}
        (d / f"{short(n)}_asic_fdb.json").write_text(json.dumps(fdb, indent=1))
    if daemon_run:
        active = {}
        for f in Path(daemon_run, "daemon").glob("*.status.json"):
            active[f.name.split(".")[0]] = json.loads(f.read_text())["active"]
        (d / "daemon_active_alerts_at_end.json").write_text(json.dumps(active, indent=1))
    print("snapshot written to", d)


def mismatches() -> dict:
    out = {}
    for n in FRR + SONIC:
        out[short(n)] = Target(n).poll()
    return out


def cleanup(report: str) -> None:
    before = mismatches()
    deleted = []
    for n in FRR:
        for key in before[short(n)]:
            if key[0] != "fdb":
                continue
            _kind, vni, mac = key
            for extra in (("self",), ("master",), ("master", "vlan", "1")):
                nsip(leaf(n), "fdb", "del", mac, "dev", f"vxlan{vni}", *extra, tool="bridge", check=False)
            deleted.append([short(n), vni, mac])
    time.sleep(5)
    after = mismatches()
    rec = {"taken_wall": time.time(), "mismatches_before": before, "deleted": deleted, "mismatches_after": after,
           "clean": not any(after.values())}
    Path(report).parent.mkdir(parents=True, exist_ok=True)
    Path(report).write_text(json.dumps(rec, indent=1))
    print(f"cleanup: {len(deleted)} keys deleted; clean={rec['clean']}; "
          f"left={ {k: v for k, v in after.items() if v} }")


if __name__ == "__main__":
    {"snapshot": snapshot, "cleanup": cleanup}[sys.argv[1]](*sys.argv[2:])
