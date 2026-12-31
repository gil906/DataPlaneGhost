"""Runtime replay of the pre-fix FRR config line behind sonic-buildimage#21034 (PR #21053).

This is NOT a reproduction of the upstream bug on a pre-fix image: the pre-fix
unified FRR config lacked `no fpm use-next-hop-groups`; on the pinned (fixed)
SONiC-vs image we re-apply `fpm use-next-hop-groups` at runtime, then a remote
peer advertises a new tenant prefix through BGP.  Negative control: the same
steps re-applying the correct line.  Whether the data plane diverges is decided
by the independent confirm() check (it resolves next-hop groups), evaluated 2 s
after injection and again at window end (`asic_correct_at_end`), not assumed.

    python -m benchmarks.v5.run_b3 --out results/b3 --trials 20 --seed 2
"""
from __future__ import annotations

import sys
import time

from . import faults
from .faults_sonic import SonicBase
from .lab import advertise, appl_db, asic_db, asic_route, vtep, vtysh, wait_for, withdraw
from .run_faults import main


class B3FpmNexthopGroups(SonicBase):
    name, category = "b3_fpm_use_nhg", "upstream_bug"
    description = ("runtime `fpm use-next-hop-groups` (pre-fix config line) then a peer advertises a prefix; "
                   "negative: `no fpm use-next-hop-groups` then the same advertisement")
    obs_s = 22.0  # long enough for two reads of the 10 s poller

    def prepare(self):
        return self.prepare_prefix()

    def inject(self, positive):
        self.injected = True
        vtysh(self.leaf, "conf t", ("" if positive else "no ") + "fpm use-next-hop-groups")
        advertise(self.origin, self.t, self.prefix)

    def asic_next_hops(self) -> list:
        """(type, ip) of every next hop the ASIC route resolves to (single object or group)."""
        keys = asic_route(self.leaf, self.prefix)
        if not keys:
            return []
        db = asic_db(self.leaf)
        oid = db.hget(keys[0], "SAI_ROUTE_ENTRY_ATTR_NEXT_HOP_ID")
        if db.exists(f"ASIC_STATE:SAI_OBJECT_TYPE_NEXT_HOP:{oid}"):
            oids = [oid]
        else:
            oids = [db.hget(k, "SAI_NEXT_HOP_GROUP_MEMBER_ATTR_NEXT_HOP_ID")
                    for k in db.scan_iter(match="ASIC_STATE:SAI_OBJECT_TYPE_NEXT_HOP_GROUP_MEMBER:*", count=1000)
                    if db.hget(k, "SAI_NEXT_HOP_GROUP_MEMBER_ATTR_NEXT_HOP_GROUP_ID") == oid]
        out = []
        for nh in oids:
            a = db.hgetall(f"ASIC_STATE:SAI_OBJECT_TYPE_NEXT_HOP:{nh}")
            out.append((a.get("SAI_NEXT_HOP_ATTR_TYPE"), a.get("SAI_NEXT_HOP_ATTR_IP")))
        return out

    def asic_correct(self) -> tuple:
        hops = self.asic_next_hops()
        return bool(hops) and all(t == "SAI_NEXT_HOP_TYPE_TUNNEL_ENCAP" and ip == vtep(self.origin)
                                  for t, ip in hops), hops

    def confirm(self, positive):
        time.sleep(2.0)
        appl = appl_db(self.leaf).hgetall(f"ROUTE_TABLE:{self.vrf}:{self.prefix}")
        correct, hops = self.asic_correct()
        return (not correct) if positive else correct, {"appl": appl, "asic_next_hops": hops, "asic_correct": correct}

    def params(self) -> dict:
        # Called by the trial runner at window end, before heal().
        out = super().params()
        if getattr(self, "injected", False):
            out["asic_correct_at_end"] = self.asic_correct()[0]
        return out

    def heal(self, positive):
        vtysh(self.leaf, "conf t", "no fpm use-next-hop-groups")
        withdraw(self.origin, self.t, self.prefix)
        wait_for(lambda: not asic_route(self.leaf, self.prefix), 20)


faults.CLASSES[B3FpmNexthopGroups.name] = B3FpmNexthopGroups

if __name__ == "__main__":
    sys.argv += ["--classes", B3FpmNexthopGroups.name]
    main()
