#!/usr/bin/env python3
"""Snapshot SONiC next-hop-group bookkeeping: orchagent CRM counter vs ASIC_DB objects.

An ASIC_DB NEXT_HOP_GROUP referenced by no ROUTE_ENTRY is a group orchagent
created but no longer uses (seen after SAI member-create failures, where the
partially filled group is never removed).

    python scripts/nhg_leak_snapshot.py results/nhg_leak_snapshot.json
"""
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from benchmarks.v5.lab import SONIC, asic_db, leaf, short  # noqa: E402
import redis  # noqa: E402


def main(out: str) -> None:
    result = {"taken_wall": time.time(), "leaves": {}}
    for n in SONIC:
        db = asic_db(leaf(n))
        counters = redis.Redis(host=db.connection_pool.connection_kwargs["host"], db=2, decode_responses=True)
        groups = [k.split("NEXT_HOP_GROUP:", 1)[1] for k in
                  db.scan_iter(match="ASIC_STATE:SAI_OBJECT_TYPE_NEXT_HOP_GROUP:oid*", count=1000)]
        routed = {db.hget(k, "SAI_ROUTE_ENTRY_ATTR_NEXT_HOP_ID") for k in
                  db.scan_iter(match="ASIC_STATE:SAI_OBJECT_TYPE_ROUTE_ENTRY:*", count=2000)}
        members = [db.hget(k, "SAI_NEXT_HOP_GROUP_MEMBER_ATTR_NEXT_HOP_GROUP_ID") for k in
                   db.scan_iter(match="ASIC_STATE:SAI_OBJECT_TYPE_NEXT_HOP_GROUP_MEMBER:*", count=1000)]
        result["leaves"][short(n)] = {
            "crm_nexthop_group_used": counters.hget("CRM:STATS", "crm_stats_nexthop_group_used"),
            "asic_next_hop_groups": len(groups),
            "asic_groups_referenced_by_no_route": [
                {"oid": g, "members": members.count(g)} for g in groups if g not in routed]}
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps(result, indent=1))
    print(json.dumps({k: (v["crm_nexthop_group_used"], v["asic_next_hop_groups"],
                          [x["members"] for x in v["asic_groups_referenced_by_no_route"]])
                      for k, v in result["leaves"].items()}))


if __name__ == "__main__":
    main(sys.argv[1])
