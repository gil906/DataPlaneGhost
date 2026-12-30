#!/usr/bin/env python3
"""Record what is left of the blast-radius test prefix after the restore.

    python scripts/check_b3_residue.py results/b3/blast_radius_residue.json
"""
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from benchmarks.v5.lab import asic_db, leaf, sh, vtysh  # noqa: E402

LEAF, PREFIX = leaf(5), "10.201.199.0/24"

asic = [k for k in asic_db(LEAF).scan_iter(match=f"ASIC_STATE:SAI_OBJECT_TYPE_ROUTE_ENTRY:*{PREFIX}*", count=2000)]
result = {
    "leaf": LEAF, "prefix": PREFIX, "taken_wall": time.time(),
    "frr_bgp": vtysh(LEAF, f"show bgp vrf Vrf_T1 ipv4 unicast {PREFIX}").strip(),
    "appl_db": sh(["docker", "exec", LEAF, "redis-cli", "-n", "0", "hgetall", f"ROUTE_TABLE:Vrf_T1:{PREFIX}"], False).stdout.split(),
    "asic_db_keys": asic,
    "swss_rec": sh(["docker", "exec", LEAF, "grep", PREFIX, "/var/log/swss/swss.rec"], False).stdout.splitlines(),
}
Path(sys.argv[1]).write_text(json.dumps(result, indent=1))
print(json.dumps({k: result[k] for k in ("frr_bgp", "appl_db", "asic_db_keys", "swss_rec")})[:900])
