"""Churn / false-positive run: a random stream of real BGP-driven changes while the
daemon (3 variants) and the 10 s poller verify continuously. No fault is injected,
so every alert is a false positive unless the data plane really diverged.

    python -m benchmarks.v5.run_churn --out results/churn --events 900 --seed 3

Events: type-5 advertise / withdraw / move, host MAC add / delete / move (type-2),
leaf-spine BGP session flaps (underlay ECMP changes).
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import time
from pathlib import Path

from .faults_sonic import sai_clear
from .lab import FRR, ROOT, SONIC, advertise, dexec, host, leaf, nsip, sh, vtysh, withdraw
from .poller import Target
from .run_faults import PERIODS, Monitors

WEIGHTS = {"advertise": 25, "withdraw": 20, "move": 10, "mac_add": 14, "mac_del": 10, "mac_move": 8,
           "session_flap": 13}


class Churn:
    def __init__(self, rng: random.Random) -> None:
        self.rng = rng
        self.prefixes: dict = {}   # prefix -> (origin, tenant)
        self.macs: dict = {}       # mac -> (host index, tenant, ip, dev)
        self.down: list = []       # (restore_at, leaf index, peer)
        self.counter = 0

    def new_prefix(self):
        for _ in range(100):
            t = self.rng.randint(1, 4)
            p = f"10.20{t}.{self.rng.randint(100, 199)}.0/24"
            if p not in self.prefixes:
                return p, t
        return None, None

    def add_mac(self, mac, h, t, ip, dev):
        dexec(host(h), f"ip link add link eth1.10{t} name {dev} address {mac} type macvlan mode bridge && "
                       f"ip addr add {ip}/24 dev {dev} && ip link set {dev} up && "
                       f"arping -q -c 2 -I {dev} -s {ip} 10.10{t}.0.1", check=False)

    def del_mac(self, mac, h, t, ip, dev):
        dexec(host(h), f"ip link del {dev}", check=False)
        if h in FRR:
            nsip(leaf(h), "fdb", "del", mac, "dev", f"eth5.10{t}", "master", tool="bridge", check=False)
            nsip(leaf(h), "neigh", "del", ip, "dev", f"br10{t}", check=False)

    def step(self) -> dict:
        kinds, weights = zip(*WEIGHTS.items())
        kind = self.rng.choices(kinds, weights)[0]
        if kind in ("withdraw", "move") and not self.prefixes:
            kind = "advertise"
        if kind == "advertise" and len(self.prefixes) >= 40:
            kind = "withdraw"
        if kind in ("mac_del", "mac_move") and not self.macs:
            kind = "mac_add"
        if kind == "mac_add" and len(self.macs) >= 16:
            kind = "mac_del"
        ev = {"type": kind}
        if kind == "advertise":
            p, t = self.new_prefix()
            o = self.rng.choice(FRR)
            advertise(o, t, p)
            self.prefixes[p] = (o, t)
            ev.update(prefix=p, origin=o)
        elif kind == "withdraw":
            p = self.rng.choice(sorted(self.prefixes))
            o, t = self.prefixes.pop(p)
            withdraw(o, t, p)
            ev.update(prefix=p, origin=o)
        elif kind == "move":
            p = self.rng.choice(sorted(self.prefixes))
            o, t = self.prefixes[p]
            o2 = self.rng.choice([x for x in FRR if x != o])
            advertise(o2, t, p)
            withdraw(o, t, p)
            self.prefixes[p] = (o2, t)
            ev.update(prefix=p, origin=o, new_origin=o2)
        elif kind == "mac_add":
            self.counter += 1
            i = self.counter
            mac = f"02:bb:{(i >> 16) & 255:02x}:{(i >> 8) & 255:02x}:{i & 255:02x}:01"
            h, t = self.rng.choice(FRR), self.rng.randint(1, 4)
            ip, dev = f"10.10{t}.0.{100 + i % 150}", f"cv{i % 10000}"
            self.add_mac(mac, h, t, ip, dev)
            self.macs[mac] = (h, t, ip, dev)
            ev.update(mac=mac, host=h, tenant=t)
        elif kind == "mac_del":
            mac = self.rng.choice(sorted(self.macs))
            h, t, ip, dev = self.macs.pop(mac)
            self.del_mac(mac, h, t, ip, dev)
            ev.update(mac=mac, host=h)
        elif kind == "mac_move":
            mac = self.rng.choice(sorted(self.macs))
            h, t, ip, dev = self.macs[mac]
            h2 = self.rng.choice([x for x in FRR if x != h])
            self.del_mac(mac, h, t, ip, dev)
            self.add_mac(mac, h2, t, ip, dev)
            self.macs[mac] = (h2, t, ip, dev)
            ev.update(mac=mac, host=h, new_host=h2)
        else:
            n = self.rng.choice(FRR + SONIC)
            if any(d[1] == n for d in self.down):
                return {"type": "noop"}
            peer = f"10.0.{self.rng.randint(1, 4)}.{2 * n - 2}"
            vtysh(leaf(n), "conf t", f"router bgp {65100 + n}", f"neighbor {peer} shutdown")
            hold = self.rng.uniform(1.0, 6.0)
            self.down.append((time.monotonic() + hold, n, peer))
            ev.update(leaf=n, peer=peer, hold_s=round(hold, 2))
        return ev

    def restore_sessions(self, force: bool = False) -> list:
        done = []
        for item in list(self.down):
            at, n, peer = item
            if force or time.monotonic() >= at:
                vtysh(leaf(n), "conf t", f"router bgp {65100 + n}", f"no neighbor {peer} shutdown")
                self.down.remove(item)
                done.append({"type": "session_restore", "leaf": n, "peer": peer})
        return done

    def cleanup(self) -> None:
        for p, (o, t) in self.prefixes.items():
            withdraw(o, t, p)
        for mac, (h, t, ip, dev) in self.macs.items():
            self.del_mac(mac, h, t, ip, dev)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--events", type=int, default=900)
    ap.add_argument("--mean-gap", type=float, default=0.8)
    ap.add_argument("--seed", type=int, default=3)
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    for n in SONIC:
        sai_clear(leaf(n))
    rng = random.Random(args.seed)
    mon = Monitors(args.out, PERIODS, ["--trace"])
    churn = Churn(rng)
    out = (args.out / "events.jsonl").open("a", buffering=1)
    meta = {"events": args.events, "mean_gap_s": args.mean_gap, "seed": args.seed, "weights": WEIGHTS}
    try:
        time.sleep(8)
        dirty = mon.wait_healthy(60)
        meta["initial_dirty"] = dirty[:10]
        meta["t_start"] = time.monotonic()
        for i in range(args.events):
            t = time.monotonic()
            try:
                recs = churn.restore_sessions() + [churn.step()]
                for r in recs:
                    out.write(json.dumps({**r, "i": i, "t": t, "ok": True}) + "\n")
            except Exception as exc:
                out.write(json.dumps({"type": "error", "i": i, "t": t, "ok": False, "error": repr(exc)}) + "\n")
            time.sleep(rng.expovariate(1.0 / args.mean_gap))
            if i % 100 == 99:
                print(f"{i + 1}/{args.events} events", flush=True)
        churn.restore_sessions(force=True)
        meta["t_stop"] = time.monotonic()
        time.sleep(30)
        meta["t_end_check"] = time.monotonic()
        meta["final_check"] = mon.dirty()[:20]
        time.sleep(12)
        # Ground truth shared by all detectors: what is still mismatched after churn stopped.
        meta["end_snapshot"] = {t.name: t.poll() for t in (Target(n) for n in FRR + SONIC)}
    finally:
        churn.restore_sessions(force=True)
        mon.stop()
        sh([sys.executable, str(ROOT / "scripts/check_churn_alerts.py"), str(args.out),
            str(args.out / "alert_checks.json")], check=False, timeout=3600)
        churn.cleanup()
        (args.out / "run_meta.json").write_text(json.dumps(meta, indent=1))


if __name__ == "__main__":
    main()
