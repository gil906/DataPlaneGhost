"""Flap test: one prefix is advertised/withdrawn with a fixed period for 10 s.

Negative trials: healthy fabric, any alert is false. Positive trials: SAI
TABLE_FULL (wrapper) for that prefix on one SONiC leaf, so the ASIC never holds
it while the control plane keeps flapping (exercises the liveness rule).
The flap loop runs inside the origin container; a kernel listener on a healthy
reference leaf counts the transitions that actually happened.

    python -m benchmarks.v5.run_flap --out results/flap --trials 20 --periods 0.4,1.0,3.0
"""
from __future__ import annotations

import argparse
import json
import random
import time
from pathlib import Path

from .faults_sonic import sai_clear, sai_config, sai_faults
from .lab import FRR, SONIC, asic_route, dexec, gw_host, leaf, pid, sh, short, vtep, wait_for, wait_quiet
from .nl import RouteEvents
from .run_faults import PERIODS, Monitors, reset_lab

DURATION = 10.0


def flap(origin: int, t: int, prefix: str, period: float) -> None:
    cycles = max(1, int(round(DURATION / period)))
    nh, half = gw_host(origin, t), period / 2
    script = (f"for i in $(seq {cycles}); do "
              f"vtysh -c 'conf t' -c 'ip route {prefix} {nh} vrf Vrf_T{t}' >/dev/null; sleep {half:.3f}; "
              f"vtysh -c 'conf t' -c 'no ip route {prefix} {nh} vrf Vrf_T{t}' >/dev/null; sleep {half:.3f}; "
              "done; echo done > /run/dpg-flap.done")
    dexec(leaf(origin), "rm -f /run/dpg-flap.done")
    sh(["docker", "exec", "-d", leaf(origin), "sh", "-c", script])


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--trials", type=int, default=20)
    ap.add_argument("--periods", default="0.4,1.0,3.0")
    ap.add_argument("--seed", type=int, default=5)
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    rng = random.Random(args.seed)
    periods = [float(p) for p in args.periods.split(",")]
    plan = [(p, pos) for p in periods for pos in (True, False)] * args.trials
    rng.shuffle(plan)
    (args.out / "run_meta.json").write_text(json.dumps(
        {"seed": args.seed, "trials": args.trials, "periods": periods, "duration_s": DURATION}))
    reset_lab()
    mon = Monitors(args.out, PERIODS, ["--trace"])
    refs = {n: RouteEvents(pid(leaf(n))) for n in FRR}
    out = (args.out / "trials.jsonl").open("a", buffering=1)
    try:
        time.sleep(8)
        for i, (period, positive) in enumerate(plan):
            target = rng.choice(SONIC)
            origin = rng.choice(FRR)
            ref = rng.choice([x for x in FRR if x != origin])
            t = rng.randint(1, 4)
            prefix = f"10.20{t}.{200 + i % 50}.0/24"
            rec = {"period_s": period, "positive": positive, "leaf": short(target), "origin": origin,
                   "origin_vtep": vtep(origin), "prefix": prefix, "affected": [["route", f"Vrf_T{t}", prefix]],
                   "valid": True}
            dirty = mon.wait_healthy()
            if dirty or asic_route(leaf(target), prefix):
                rec.update(valid=False, exclusion="baseline not healthy", dirty=dirty[:5])
                out.write(json.dumps(rec) + "\n")
                reset_lab()
                mon.last_heal = time.monotonic()
                continue
            before = sai_faults(leaf(target))
            if positive:
                sai_config(leaf(target), target_api="route", prefix=prefix)
            time.sleep(rng.uniform(0, 10))
            rec["load_before"] = wait_quiet(120)
            refs[ref].read()
            rec["t0"] = time.monotonic()
            flap(origin, t, prefix, period)
            seen = []
            while time.monotonic() < rec["t0"] + DURATION * 2:
                seen += [op for op, p, _tb in refs[ref].read() if p == prefix]
                if dexec(leaf(origin), "cat /run/dpg-flap.done 2>/dev/null", check=False).strip():
                    break
                time.sleep(0.05)
            rec["t_flap_end"] = time.monotonic()
            end = time.monotonic() + 3.0
            while time.monotonic() < end:
                seen += [op for op, p, _tb in refs[ref].read() if p == prefix]
                time.sleep(0.05)
            rec["t_end"] = time.monotonic()
            hits = sai_faults(leaf(target)) - before
            rec.update(ref_leaf=short(ref), ref_installs=seen.count("add"), ref_removes=seen.count("del"),
                       sai_faults=hits, confirmed=bool((hits > 0) == positive and seen.count("add") >= 2))
            sai_clear(leaf(target))
            wait_for(lambda: not asic_route(leaf(target), prefix), 15)
            mon.last_heal = time.monotonic()
            out.write(json.dumps(rec) + "\n")
            print(f"{i + 1}/{len(plan)} period={period} {'pos' if positive else 'neg'} "
                  f"installs/removes={rec['ref_installs']}/{rec['ref_removes']} sai={hits}", flush=True)
        time.sleep(12)  # let the poller finish a cycle that covers the last window
    finally:
        reset_lab()
        mon.stop()


if __name__ == "__main__":
    main()
