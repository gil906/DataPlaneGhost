"""Fault classes with matching negative controls.

Each class: prepare() reaches a healthy starting state and picks targets;
inject(positive) performs the action (negative = same actions without the fault);
confirm(positive) independently checks (iproute2 / redis / bgpd) that the
intended effect happened; heal() restores the lab. `affected` lists key prefixes
used ONLY for offline scoring; nothing here is passed to the detector.

This file: FRR/Linux data-plane tampering (artificial injections behind the
control plane's back) and zebra stalls. faults_sonic.py: SAI failures and stalls.
"""
from __future__ import annotations

import time

from .faults_base import UNUSED_PREFIX, Fault
from .faults_sonic import SONIC_CLASSES, sai_clear
from .lab import (FRR, SONIC, advertise, bgp_nexthops, dexec, host_mac, nsip, nsjson, vtep, wait_for,
                  withdraw)


class Tamper(Fault):
    category = "tamper"

    def reinstall(self, *route_spec: str) -> None:
        """Delete our rewritten route; zebra reinstalls its own. Fall back to a rewrite."""
        nsip(self.leaf, "route", "del", *route_spec[:3], check=False)
        time.sleep(1.0)
        if not nsjson(self.leaf, "route", "show", *route_spec[:3]):
            nsip(self.leaf, "route", "replace", *route_spec, check=False)


class Blackhole(Tamper):
    name = "frr_blackhole"
    description = ("rogue blackhole route on a BGP-learned prefix; negative: same command on a prefix no "
                   "BGP route uses (any kernel route on the prefix, even high-metric, makes zebra withdraw "
                   "its BGP route)")

    def inject(self, positive):
        self.target = self.prefix if positive else UNUSED_PREFIX
        self.details["blackholed"] = self.target
        nsip(self.leaf, "route", "add", "blackhole", self.target, "vrf", self.vrf, "metric", "1")
        self.affected = [["route", self.vrf, self.target]]

    def confirm(self, positive):
        err = self.route_get_error(self.vrf, self.target)
        if positive:
            return "Invalid argument" in err, {"route_get_error": err}
        gw = self.route_get(self.vrf, self.prefix).get("gateway")
        return "Invalid argument" in err and gw == vtep(self.m), {"route_get_error": err, "prefix_gw": gw}

    def heal(self, positive):
        nsip(self.leaf, "route", "del", "blackhole", self.target, "vrf", self.vrf, "metric", "1", check=False)


class NextHopRewrite(Tamper):
    name = "frr_nexthop_rewrite"
    description = "kernel route rewritten to a wrong VTEP; negative: rewritten with the correct VTEP"

    def spec(self, x):
        return [self.prefix, "vrf", self.vrf, "via", vtep(x), "dev", f"br400{self.t}", "onlink",
                "proto", "bgp", "metric", "20"]

    def inject(self, positive):
        self.x = self.rng.choice([i for i in FRR + SONIC if i not in (self.n, self.m)]) if positive else self.m
        self.details["written_vtep"] = vtep(self.x)
        nsip(self.leaf, "route", "replace", *self.spec(self.x))
        self.affected = [["route", self.vrf, self.prefix]]

    def confirm(self, positive):
        r = self.route_get(self.vrf, self.prefix)
        return r.get("gateway") == vtep(self.x), r

    def heal(self, positive):
        self.reinstall(*self.spec(self.m))


class FdbRewrite(Tamper):
    name = "frr_fdb_rewrite"
    description = "remote host MAC FDB entry points to a wrong VTEP; negative: rewritten with the correct VTEP"

    def prepare(self):
        self.mac, self.dev = host_mac(self.m, self.t), f"vxlan100{self.t}"
        self.details.update(mac=self.mac, vni=1000 + self.t)
        return wait_for(lambda: self.dst() == vtep(self.m), 30)

    def dst(self):
        for e in nsjson(self.leaf, "fdb", "show", "dev", self.dev, tool="bridge"):
            if e.get("mac") == self.mac and e.get("dst"):
                return e["dst"]
        return None

    def write(self, ip):
        nsip(self.leaf, "fdb", "replace", self.mac, "dev", self.dev, "dst", ip, "self", "extern_learn",
             tool="bridge")

    def inject(self, positive):
        self.x = self.rng.choice([i for i in FRR + SONIC if i not in (self.n, self.m)]) if positive else self.m
        self.details["written_vtep"] = vtep(self.x)
        self.write(vtep(self.x))
        self.affected = [["fdb", 1000 + self.t, self.mac]]

    def confirm(self, positive):
        d = self.dst()
        return d == vtep(self.x), {"dst": d}

    def heal(self, positive):
        self.write(vtep(self.m))


class RmacRewrite(Tamper):
    name = "frr_rmac_rewrite"
    description = "router-MAC neighbour of a remote VTEP rewritten (bogus MAC); negative: rewritten with the same MAC"

    def lladdr(self):
        out = nsjson(self.leaf, "neigh", "show", vtep(self.m), "dev", f"br400{self.t}")
        return out[0].get("lladdr") if out else None

    def prepare(self):
        self.good = self.lladdr()
        self.details.update(remote_vtep=vtep(self.m), rmac=self.good)
        return self.good is not None

    def write(self, mac):
        nsip(self.leaf, "neigh", "replace", vtep(self.m), "lladdr", mac, "dev", f"br400{self.t}",
             "nud", "noarp", "extern_learn")

    def inject(self, positive):
        self.write("02:00:de:ad:be:ef" if positive else self.good)
        self.affected = [["rmac", 5000 + self.t, vtep(self.m)], ["route", self.vrf]]

    def confirm(self, positive):
        now = self.lladdr()
        return (now != self.good) if positive else (now == self.good), {"lladdr": now}

    def heal(self, positive):
        self.write(self.good)


class PartialEcmp(Tamper):
    name = "frr_partial_ecmp"
    description = "underlay route to a VTEP rewritten with 3 of 4 spine next hops; negative: all 4"

    def hops(self):
        out = nsjson(self.leaf, "route", "show", f"{vtep(self.m)}/32")
        if not out:
            return []
        r = out[0]
        return [(h["gateway"], h["dev"]) for h in r.get("nexthops", [r]) if "gateway" in h]

    def prepare(self):
        self.all = sorted(self.hops())
        self.details.update(remote_vtep=vtep(self.m))
        return len(self.all) == 4

    def spec(self, hops):
        spec = [f"{vtep(self.m)}/32", "proto", "bgp", "metric", "20"]
        for gw, dev in hops:
            spec += ["nexthop", "via", gw, "dev", dev]
        return spec

    def inject(self, positive):
        hops = list(self.all)
        if positive:
            self.details["dropped_nexthop"] = hops.pop(self.rng.randrange(4))[0]
        self.written = hops
        nsip(self.leaf, "route", "replace", *self.spec(hops))
        self.affected = [["underlay", vtep(self.m)]]

    def confirm(self, positive):
        h = self.hops()
        return len(h) == len(self.written), {"nexthops": h}

    def heal(self, positive):
        nsip(self.leaf, "route", "del", f"{vtep(self.m)}/32", check=False)
        time.sleep(1.0)
        if len(self.hops()) != 4:
            nsip(self.leaf, "route", "replace", *self.spec(self.all), check=False)


class VrfLeak(Tamper):
    name = "frr_vrf_leak"
    description = "tenant prefix installed into another tenant's VRF; negative: same route rewritten in its own VRF"

    def inject(self, positive):
        self.t2 = self.rng.choice([x for x in (1, 2, 3, 4) if x != self.t]) if positive else self.t
        self.details["leaked_into"] = f"Vrf_T{self.t2}"
        self.spec = [self.prefix, "vrf", f"Vrf_T{self.t2}", "via", vtep(self.m), "dev", f"br400{self.t2}",
                     "onlink", "proto", "bgp", "metric", "20"]
        nsip(self.leaf, "route", "replace", *self.spec)
        self.affected = [["route", f"Vrf_T{self.t2}", self.prefix]]

    def confirm(self, positive):
        r = self.route_get(f"Vrf_T{self.t2}", self.prefix)
        return r.get("dev") == f"br400{self.t2}", r

    def heal(self, positive):
        if positive:
            nsip(self.leaf, "route", "del", self.prefix, "vrf", f"Vrf_T{self.t2}", check=False)
        else:
            self.reinstall(*self.spec)


class SelfHealedDelete(Fault):
    name, category = "frr_selfheal_delete", "transient"
    description = "external deletion of a zebra route, which zebra reinstalls by itself (expected: no alert)"
    has_positive = False

    def inject(self, positive):
        nsip(self.leaf, "route", "del", self.prefix, "vrf", self.vrf)
        self.affected = [["route", self.vrf, self.prefix]]

    def confirm(self, positive):
        time.sleep(1.0)
        r = self.kernel_route(self.vrf, self.prefix)
        return bool(r), r


# -------------------------------------------------------------- FIB programmer stalls
class ZebraStall(Fault):
    category = "fib_stall"

    def prepare(self):
        self.origin = self.rng.choice([x for x in FRR if x != self.n])
        self.prefix = f"10.20{self.t}.{100 + self.seq % 100}.0/24"
        self.details.update(origin=self.origin, origin_vtep=vtep(self.origin))
        self.affected = [["route", self.vrf, self.prefix]]
        return not self.kernel_route(self.vrf, self.prefix)

    def installed_via(self, x):
        r = self.kernel_route(self.vrf, self.prefix)
        return bool(r) and r[0].get("gateway") == vtep(x)

    def stall(self):
        dexec(self.leaf, "kill -STOP $(pidof watchfrr zebra)")

    def resume(self):
        dexec(self.leaf, "kill -CONT $(pidof watchfrr zebra)")


class StallAdvertise(ZebraStall):
    name = "frr_stall_advertise"
    description = "zebra stopped while a peer advertises a new prefix (missing FIB entry)"

    def inject(self, positive):
        if positive:
            self.stall()
        advertise(self.origin, self.t, self.prefix)

    def confirm(self, positive):
        time.sleep(1.0)
        nh = bgp_nexthops(self.leaf, self.vrf, self.prefix)
        r = self.kernel_route(self.vrf, self.prefix)
        ok = vtep(self.origin) in nh and (not r if positive else self.installed_via(self.origin))
        return ok, {"bgp": nh, "kernel": r}

    def heal(self, positive):
        if positive:
            self.resume()
        withdraw(self.origin, self.t, self.prefix)
        wait_for(lambda: not self.kernel_route(self.vrf, self.prefix), 20)


class StallWithdraw(ZebraStall):
    name = "frr_stall_withdraw"
    description = "zebra stopped while a peer withdraws a prefix (stale FIB entry)"

    def prepare(self):
        if not super().prepare():
            return False
        advertise(self.origin, self.t, self.prefix)
        return wait_for(lambda: self.installed_via(self.origin), 20)

    def inject(self, positive):
        if positive:
            self.stall()
        withdraw(self.origin, self.t, self.prefix)

    def confirm(self, positive):
        time.sleep(1.0)
        nh = bgp_nexthops(self.leaf, self.vrf, self.prefix)
        r = self.kernel_route(self.vrf, self.prefix)
        return not nh and (bool(r) if positive else not r), {"bgp": nh, "kernel": r}

    def heal(self, positive):
        if positive:
            self.resume()
        wait_for(lambda: not self.kernel_route(self.vrf, self.prefix), 20)


class StallMove(ZebraStall):
    name = "frr_stall_move"
    description = "zebra stopped while a prefix moves to another VTEP (stale next hop)"

    def prepare(self):
        if not super().prepare():
            return False
        self.origin2 = self.rng.choice([x for x in FRR if x not in (self.n, self.origin)])
        self.details.update(new_origin=self.origin2)
        advertise(self.origin, self.t, self.prefix)
        return wait_for(lambda: self.installed_via(self.origin), 20)

    def inject(self, positive):
        if positive:
            self.stall()
        advertise(self.origin2, self.t, self.prefix)
        withdraw(self.origin, self.t, self.prefix)

    def confirm(self, positive):
        time.sleep(1.5)
        nh = bgp_nexthops(self.leaf, self.vrf, self.prefix)
        ok = vtep(self.origin2) in nh and self.installed_via(self.origin if positive else self.origin2)
        return ok, {"bgp": nh, "kernel": self.kernel_route(self.vrf, self.prefix)}

    def heal(self, positive):
        if positive:
            self.resume()
        withdraw(self.origin2, self.t, self.prefix)
        wait_for(lambda: not self.kernel_route(self.vrf, self.prefix), 20)


CLASSES = {c.name: c for c in (Blackhole, NextHopRewrite, FdbRewrite, RmacRewrite, PartialEcmp, VrfLeak,
                               SelfHealedDelete, StallAdvertise, StallWithdraw, StallMove, *SONIC_CLASSES)}
__all__ = ["CLASSES", "sai_clear"]
