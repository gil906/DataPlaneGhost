#!/usr/bin/env python3
"""Show what SONiC's route_check.py sees while orchagent is stalled.

fpmsyncd writes routes through a ProducerStateTable: until orchagent consumes a
route it exists only in the staging table `_ROUTE_TABLE`, not in `ROUTE_TABLE`,
so APPL_DB and ASIC_DB agree. Repeats the stall on every SONiC leaf, needs root.

    python scripts/route_check_blindspot.py results/v6/route_check_blindspot.json
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from benchmarks.v5.lab import FRR, SONIC, advertise, appl_db, asic_route, dexec, leaf, short, wait_for, withdraw  # noqa: E402
from benchmarks.v5.route_check_poller import check_once  # noqa: E402


def trial(n: int, origin: int, i: int) -> dict:
    target, prefix = leaf(n), f"10.201.{180 + i}.0/24"
    dexec(target, "pkill -STOP -x orchagent")
    try:
        advertise(origin, 1, prefix)
        time.sleep(4.0)
        db = appl_db(target)
        rec = {"leaf": short(n), "prefix": prefix,
               "in_ROUTE_TABLE": bool(db.exists(f"ROUTE_TABLE:Vrf_T1:{prefix}")),
               "in__ROUTE_TABLE": bool(db.exists(f"_ROUTE_TABLE:Vrf_T1:{prefix}")),
               "in_ASIC_DB": bool(asic_route(target, prefix))}
        rec["route_check"] = check_once(target)
    finally:
        dexec(target, "pkill -CONT -x orchagent")
    rec["installed_after_resume"] = wait_for(lambda: bool(asic_route(target, prefix)), 20)
    withdraw(origin, 1, prefix)
    wait_for(lambda: not asic_route(target, prefix), 20)
    return rec


def main() -> None:
    out = [trial(n, FRR[i % len(FRR)], i) for i, n in enumerate(SONIC * 3)]
    Path(sys.argv[1]).parent.mkdir(parents=True, exist_ok=True)
    Path(sys.argv[1]).write_text(json.dumps(out, indent=1))
    for r in out:
        print(r["leaf"], r["in_ROUTE_TABLE"], r["in__ROUTE_TABLE"], r["in_ASIC_DB"], r["route_check"]["rc"],
              r["installed_after_resume"])


if __name__ == "__main__":
    main()
