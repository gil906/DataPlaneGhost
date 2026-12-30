#!/usr/bin/env python3
"""Independent check of B3's blast radius: next-hop types of all tenant ROUTE_ENTRYs in
ASIC_DB on one SONiC leaf, before the pre-fix line, after it plus one new
advertisement, and after restoring.  Read directly from Redis (not the daemon).

    python scripts/check_b3_blast_radius.py results/b3/blast_radius_check.json
"""
import json
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from benchmarks.v5.lab import advertise, asic_db, leaf, vtysh, withdraw  # noqa: E402

LEAF, PREFIX = leaf(5), "10.201.199.0/24"


def next_hop_types() -> dict:
    db = asic_db(LEAF)
    types = Counter()
    for k in db.scan_iter(match='ASIC_STATE:SAI_OBJECT_TYPE_ROUTE_ENTRY:*"dest":"10.[12]0[1-4].*', count=2000):
        oid = db.hget(k, "SAI_ROUTE_ENTRY_ATTR_NEXT_HOP_ID") or ""
        if db.exists(f"ASIC_STATE:SAI_OBJECT_TYPE_NEXT_HOP:{oid}"):
            types[db.hget(f"ASIC_STATE:SAI_OBJECT_TYPE_NEXT_HOP:{oid}", "SAI_NEXT_HOP_ATTR_TYPE")] += 1
        elif db.exists(f"ASIC_STATE:SAI_OBJECT_TYPE_NEXT_HOP_GROUP:{oid}"):
            types["next_hop_group"] += 1
        else:
            types["router_interface_or_other"] += 1
    return dict(types)


def main(out: str) -> None:
    result = {"leaf": LEAF, "taken_wall": time.time(), "before": next_hop_types()}
    try:
        vtysh(LEAF, "conf t", "fpm use-next-hop-groups")
        advertise(1, 1, PREFIX)
        time.sleep(5)
        result["with_prefix_line"] = next_hop_types()
    finally:
        vtysh(LEAF, "conf t", "no fpm use-next-hop-groups")
        withdraw(1, 1, PREFIX)
    time.sleep(8)
    result["restored"] = next_hop_types()
    Path(out).write_text(json.dumps(result, indent=1))
    print(json.dumps(result))


if __name__ == "__main__":
    main(sys.argv[1])
