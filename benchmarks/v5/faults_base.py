"""Base class of a fault trial (see faults.py)."""
from __future__ import annotations

import random

from .lab import FRR, SONIC, leaf, nsjson, pid, sh

UNUSED_PREFIX = "10.209.209.0/24"   # never advertised by anyone
NOMATCH_MAC = "02:aa:ff:ff:ff:fe"


class Fault:
    name = category = ""
    target_kind = "frr"
    description = ""
    has_positive = True
    obs_s = 22.0  # long enough for two reads of the 10 s poller

    def __init__(self, rng: random.Random, seq: int) -> None:
        self.rng, self.seq = rng, seq
        self.n = rng.choice(FRR if self.target_kind == "frr" else SONIC)
        self.leaf = leaf(self.n)
        self.t = rng.randint(1, 4)
        self.m = rng.choice([x for x in FRR + SONIC if x != self.n])
        self.vrf = f"Vrf_T{self.t}"
        self.prefix = f"10.20{self.t}.{self.m}.0/24"
        self.affected: list = []
        self.details: dict = {}

    def params(self) -> dict:
        return {"leaf_index": self.n, "remote_index": self.m, "tenant": self.t, "prefix": self.prefix,
                **self.details}

    def prepare(self) -> bool:
        return True

    def inject(self, positive: bool) -> None:
        raise NotImplementedError

    def confirm(self, positive: bool) -> tuple:
        raise NotImplementedError

    def heal(self, positive: bool) -> None:
        pass

    # helpers
    def route_get(self, vrf: str, prefix: str) -> dict:
        probe = prefix.rsplit(".", 1)[0] + ".1"
        out = nsjson(self.leaf, "route", "get", probe, "vrf", vrf)
        return out[0] if out else {}

    def route_get_error(self, vrf: str, prefix: str) -> str:
        """stderr of `ip route get` (a blackhole route makes it fail with 'Invalid argument')."""
        probe = prefix.rsplit(".", 1)[0] + ".1"
        p = sh(["nsenter", "-t", str(pid(self.leaf)), "-n", "ip", "route", "get", probe, "vrf", vrf], False)
        return p.stderr.strip() if p.returncode else ""

    def kernel_route(self, vrf: str, prefix: str) -> list:
        return nsjson(self.leaf, "route", "show", prefix, "vrf", vrf)
