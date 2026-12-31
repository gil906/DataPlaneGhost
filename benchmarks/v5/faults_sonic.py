"""SONiC-vs fault classes: SAI-boundary failures (LD_PRELOAD wrapper, control plane
really advertises) and orchagent stalls. See faults.py for the trial protocol."""
from __future__ import annotations

import time

from .faults_base import NOMATCH_MAC, UNUSED_PREFIX, Fault
from .lab import (FRR, SONIC, advertise, appl_db, asic_fdb, asic_nexthop_count, asic_route, bgp_nexthops,
                  dexec, host, leaf, nsip, vtep, vtysh, wait_for, withdraw)


def sai_config(container: str, **kv) -> None:
    body = "".join(f"{k}={v}\\n" for k, v in {"enabled": 1, "status": "SAI_STATUS_TABLE_FULL", **kv}.items())
    dexec(container, f"printf '{body}' > /var/run/dpg_sai_fault.cfg.tmp && "
                     "mv /var/run/dpg_sai_fault.cfg.tmp /var/run/dpg_sai_fault.cfg")


def sai_clear(container: str) -> None:
    dexec(container, "rm -f /var/run/dpg_sai_fault.cfg")


def sai_faults(container: str) -> int:
    return int(dexec(container, "cat /var/run/dpg_sai_fault.log 2>/dev/null | wc -l").strip())


class SonicBase(Fault):
    target_kind = "sonic"

    def prepare_prefix(self):
        self.origin = self.rng.choice(FRR)
        self.prefix = f"10.20{self.t}.{100 + self.seq % 100}.0/24"
        self.details.update(origin=self.origin, origin_vtep=vtep(self.origin))
        self.affected = [["route", self.vrf, self.prefix]]
        return not asic_route(self.leaf, self.prefix)


class SaiRoute(SonicBase):
    name, category = "sonic_sai_route", "sai_failure"
    description = "SAI TABLE_FULL on create of an advertised route; negative: wrapper armed for another prefix"

    def prepare(self):
        return self.prepare_prefix()

    def inject(self, positive):
        self.before = sai_faults(self.leaf)
        sai_config(self.leaf, target_api="route", prefix=self.prefix if positive else UNUSED_PREFIX)
        advertise(self.origin, self.t, self.prefix)

    def confirm(self, positive):
        time.sleep(1.5)
        appl = bool(appl_db(self.leaf).exists(f"ROUTE_TABLE:{self.vrf}:{self.prefix}"))
        asic = bool(asic_route(self.leaf, self.prefix))
        hits = sai_faults(self.leaf) - self.before
        return appl and (not asic and hits > 0 if positive else asic and hits == 0), \
            {"appl": appl, "asic": asic, "sai_faults": hits}

    def heal(self, positive):
        sai_clear(self.leaf)
        wait_for(lambda: bool(asic_route(self.leaf, self.prefix)), 20)
        withdraw(self.origin, self.t, self.prefix)
        wait_for(lambda: not asic_route(self.leaf, self.prefix), 20)


class SaiFdb(SonicBase):
    name, category = "sonic_sai_fdb", "sai_failure"
    description = "SAI TABLE_FULL on create of a newly advertised remote MAC; negative: armed for another MAC"

    def prepare(self):
        self.origin = self.rng.choice(FRR)
        self.mac = f"02:aa:{self.seq % 256:02x}:{self.seq // 256:02x}:{self.t:02x}:{self.origin:02x}"
        self.ip = f"10.10{self.t}.0.{150 + self.seq % 100}"
        self.dev = f"mv{self.seq % 1000}"
        self.details.update(origin=self.origin, mac=self.mac, host_ip=self.ip)
        self.affected = [["fdb", 1000 + self.t, self.mac], ["route", self.vrf, f"{self.ip}/32"]]
        return not asic_fdb(self.leaf, self.mac)

    def inject(self, positive):
        self.before = sai_faults(self.leaf)
        sai_config(self.leaf, target_api="fdb", mac=self.mac if positive else NOMATCH_MAC)
        dexec(host(self.origin), f"ip link add link eth1.10{self.t} name {self.dev} address {self.mac} "
              f"type macvlan mode bridge && ip addr add {self.ip}/24 dev {self.dev} && "
              f"ip link set {self.dev} up && arping -q -c 2 -I {self.dev} -s {self.ip} 10.10{self.t}.0.1",
              check=False)

    def confirm(self, positive):
        time.sleep(1.5)
        appl = bool(appl_db(self.leaf).exists(f"VXLAN_FDB_TABLE:Vlan10{self.t}:{self.mac}"))
        asic = bool(asic_fdb(self.leaf, self.mac))
        hits = sai_faults(self.leaf) - self.before
        return (not asic and hits > 0) if positive else (asic and hits == 0), \
            {"appl": appl, "asic": asic, "sai_faults": hits}

    def heal(self, positive):
        sai_clear(self.leaf)
        wait_for(lambda: bool(asic_fdb(self.leaf, self.mac)), 10)
        dexec(host(self.origin), f"ip link del {self.dev}", check=False)
        o = leaf(self.origin)
        nsip(o, "fdb", "del", self.mac, "dev", f"eth5.10{self.t}", "master", tool="bridge", check=False)
        nsip(o, "neigh", "del", self.ip, "dev", f"br10{self.t}", check=False)
        wait_for(lambda: not asic_fdb(self.leaf, self.mac), 20)


class SaiNhg(SonicBase):
    name, category = "sonic_sai_nhg", "sai_failure"
    description = ("underlay BGP session flap while SAI fails one NHG-member create (orchagent may or may "
                   "not recover; only persistent divergence is scored); negative: same flap with the wrapper "
                   "armed for a route nobody advertises")
    obs_s = 30.0

    def prepare(self):
        self.spine = self.rng.randint(1, 4)
        self.peer = f"10.0.{self.spine}.{2 * self.n - 2}"
        self.asn = 65100 + self.n
        self.details.update(neighbor=self.peer)
        self.affected = [["underlay"]]
        if not self.full_ecmp():
            self.flap()
            if not wait_for(self.full_ecmp, 30):
                return False
        vtysh(self.leaf, "conf t", f"router bgp {self.asn}", f"neighbor {self.peer} shutdown")
        return wait_for(lambda: all(c == 3 for c in self.counts()), 20)

    def flap(self):
        vtysh(self.leaf, "conf t", f"router bgp {self.asn}", f"neighbor {self.peer} shutdown")
        time.sleep(3)
        vtysh(self.leaf, "conf t", f"router bgp {self.asn}", f"no neighbor {self.peer} shutdown")

    def counts(self):
        return [asic_nexthop_count(self.leaf, f"{vtep(x)}/32") for x in FRR + SONIC if x != self.n]

    def full_ecmp(self):
        return all(c == 4 for c in self.counts())

    def inject(self, positive):
        self.before = sai_faults(self.leaf)
        if positive:
            sai_config(self.leaf, target_api="nhg", max_faults=1)
        else:
            sai_config(self.leaf, target_api="route", prefix=UNUSED_PREFIX)
        vtysh(self.leaf, "conf t", f"router bgp {self.asn}", f"no neighbor {self.peer} shutdown")

    def confirm(self, positive):
        time.sleep(9.0)  # BGP session re-establishment (connect timer 3 s) and orchagent processing
        counts = self.counts()
        hits = sai_faults(self.leaf) - self.before
        ok = (hits > 0 and any(c != 4 for c in counts)) if positive else (hits == 0 and self.full_ecmp())
        return ok, {"nexthop_counts": counts, "sai_faults": hits}

    def heal(self, positive):
        sai_clear(self.leaf)
        for _attempt in range(2):
            if wait_for(self.full_ecmp, 5):
                return
            self.flap()
        wait_for(self.full_ecmp, 30)


class OrchStall(SonicBase):
    category = "pipeline_stall"

    def stall(self):
        dexec(self.leaf, "pkill -STOP -x orchagent")

    def resume(self):
        dexec(self.leaf, "pkill -CONT -x orchagent")


class OrchStallAdvertise(OrchStall):
    name = "sonic_stall_advertise"
    description = "orchagent stopped while a peer advertises a new prefix (missing ASIC entry)"

    def prepare(self):
        return self.prepare_prefix()

    def inject(self, positive):
        if positive:
            self.stall()
        advertise(self.origin, self.t, self.prefix)

    def confirm(self, positive):
        time.sleep(1.5)
        nh, asic = bgp_nexthops(self.leaf, self.vrf, self.prefix), bool(asic_route(self.leaf, self.prefix))
        return bool(nh) and asic != positive, {"bgp": nh, "asic": asic}

    def heal(self, positive):
        self.resume()
        wait_for(lambda: bool(asic_route(self.leaf, self.prefix)), 20)
        withdraw(self.origin, self.t, self.prefix)
        wait_for(lambda: not asic_route(self.leaf, self.prefix), 20)


class OrchStallWithdraw(OrchStall):
    name = "sonic_stall_withdraw"
    description = "orchagent stopped while a peer withdraws a prefix (stale ASIC entry)"

    def prepare(self):
        if not self.prepare_prefix():
            return False
        advertise(self.origin, self.t, self.prefix)
        return wait_for(lambda: bool(asic_route(self.leaf, self.prefix)), 20)

    def inject(self, positive):
        if positive:
            self.stall()
        withdraw(self.origin, self.t, self.prefix)

    def confirm(self, positive):
        time.sleep(1.5)
        nh, asic = bgp_nexthops(self.leaf, self.vrf, self.prefix), bool(asic_route(self.leaf, self.prefix))
        return not nh and asic == positive, {"bgp": nh, "asic": asic}

    def heal(self, positive):
        self.resume()
        wait_for(lambda: not asic_route(self.leaf, self.prefix), 20)


SONIC_CLASSES = (SaiRoute, SaiFdb, SaiNhg, OrchStallAdvertise, OrchStallWithdraw)
