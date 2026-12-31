"""Prefix-scale sweep across detectors: N extra EVPN type-5 /32 prefixes from one FRR leaf.

For every N and every repetition, each detector (daemon incremental / full, pollers
at 1, 2 and 10 s) is started fresh, in random order, and measured: CPU of the detector,
of bgpd and of the SONiC redis-server over an idle window and a churn window, then
detection latency for blackhole faults on FRR leaves and SAI route failures on SONiC
leaves, each paired with a negative control (same commands, unused prefix). The "off"
condition runs no detector: it measures only bgpd and redis CPU in the same windows.

    python -m benchmarks.v5.run_scale --out results/v6/scale --sizes 0,2000,5000 --reps 3
"""
from __future__ import annotations

import argparse
import json
import os
import random
import time
from pathlib import Path

from .faults_base import UNUSED_PREFIX
from .faults_sonic import sai_clear, sai_config, sai_faults
from .lab import (FRR, SONIC, advertise, asic_db, asic_route, leaf, nsip, pid, sh, short, wait_quiet,
                  withdraw)
from .run_convergence import Daemon, cpu_s, pids_of, rss_mib
from .run_faults import reset_lab

ORIGIN, TENANT = 2, 1
CONDITIONS = ("off", "incremental", "full", "poll1", "poll2", "poll10")
TIMEOUT = 40.0
NEGATIVE_WATCH = 15.0  # same false-alarm exposure for every detector
WARMUP = 30.0  # one periodic resync period before CPU is measured


class NoDetector:
    """The "off" baseline."""
    condition = "off"
    pids: tuple = ()

    def stop(self) -> None:
        pass


def extra(i: int) -> str:
    return f"172.20.{i // 250}.{i % 250 + 1}/32"


def set_routes(start: int, stop: int, add: bool) -> None:
    """Configure/remove static routes on the origin leaf in vtysh files of at most 2000 routes
    (one command-line argument must stay below the kernel's 128 KiB limit)."""
    for first in range(start, stop, 2000):
        lines = ["configure terminal", f"vrf Vrf_T{TENANT}"]
        lines += [f"{'' if add else 'no '}ip route {extra(i)} 10.101.0.12" for i in range(first, min(first + 2000, stop))]
        lines += ["exit-vrf"]
        sh(["docker", "exec", "-i", leaf(ORIGIN), "sh", "-c",
            "cat > /run/dpg-scale.conf <<'EOF'\n" + "\n".join(lines) + "\nEOF\nvtysh -f /run/dpg-scale.conf"],
           check=False, timeout=1800)


def installed_counts() -> dict:
    """How many of the extra /32s each observer currently holds."""
    out = {}
    for n in FRR:
        if n != ORIGIN:
            routes = nsip(leaf(n), "route", "show", "vrf", f"Vrf_T{TENANT}")
            out[short(n)] = sum(1 for line in routes.splitlines() if line.startswith("172.20."))
    for n in SONIC:
        out[short(n)] = sum(1 for _k in asic_db(leaf(n)).scan_iter(
            match='ASIC_STATE:SAI_OBJECT_TYPE_ROUTE_ENTRY:*"dest":"172.20.*', count=2000))
    return out


def wait_converged(size: int, timeout: float = 1200) -> tuple:
    t0 = time.monotonic()
    while True:
        counts = installed_counts()
        if all(c == size for c in counts.values()) or time.monotonic() - t0 > timeout:
            return time.monotonic() - t0, counts
        time.sleep(3)


# -- detector output ------------------------------------------------------
def poll_reads(d: Daemon, name: str) -> list:
    out = []
    for line in (d.dir / f"{name}.jsonl").read_bytes()[-2_000_000:].splitlines():
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if "mismatch" in r:
            out.append(r)
    return out


def reports(d: Daemon, name: str, since: float) -> list:
    """(time, key) reported on one leaf after `since`."""
    if d.condition.startswith("poll"):
        return [(r["done"], k) for r in poll_reads(d, name) if r["start"] >= since for k in r["mismatch"]]
    path = d.dir / f"{name}.full.alerts.jsonl"
    alerts = [json.loads(x) for x in path.read_text().splitlines()]
    return [(a["t_mono"], a["key"]) for a in alerts if a["kind"] == "ALERT" and a["t_mono"] >= since]


def wait_clean(d: Daemon, timeout: float = 180) -> bool:
    t0 = time.monotonic()
    names = [short(n) for n in FRR + SONIC]
    while time.monotonic() - t0 < timeout:
        if d.condition.startswith("poll"):
            last = [next(iter(reversed(poll_reads(d, n))), None) for n in names]
            if all(r and r["start"] > t0 and not r["mismatch"] for r in last):
                return True
        else:
            sts = [json.loads((d.dir / f"{n}.status.json").read_text()) for n in names]
            if all(s["t_mono"] > t0 and not any(s["active"].values()) and not any(s["pending"].values())
                   for s in sts):
                return True
        time.sleep(0.3)
    return False


def first_report(d: Daemon, name: str, key: list, t0: float):
    end = t0 + TIMEOUT
    while time.monotonic() < end:
        found = [t for t, k in reports(d, name, t0) if k == key]
        if found:
            return round(min(found) - t0, 4)
        time.sleep(0.2)
    return None


def any_report(d: Daemon, t0: float) -> list:
    return [[short(n), k] for n in FRR + SONIC for _t, k in reports(d, short(n), t0)][:5]


def fault_trials(d: Daemon, rng: random.Random, count: int, raw, base: dict) -> None:
    for i in range(count):
        for positive in rng.sample([True, False], 2):
            # kernel blackhole tamper
            rec = {**base, "fib": "kernel", "trial": i, "positive": positive, "clean": wait_clean(d)}
            time.sleep(rng.uniform(0, 10 if d.condition == "poll10" else 2))
            n, t = rng.choice([x for x in FRR if x != ORIGIN]), rng.choice([2, 3, 4])
            prefix = f"10.20{t}.{ORIGIN}.0/24" if positive else UNUSED_PREFIX
            t0 = time.monotonic()
            nsip(leaf(n), "route", "add", "blackhole", prefix, "vrf", f"Vrf_T{t}", "metric", "1")
            probe = sh(["nsenter", "-t", str(pid(leaf(n))), "-n", "ip", "route", "get",
                        prefix.replace(".0/24", ".1"), "vrf", f"Vrf_T{t}"], False)
            rec.update(leaf=short(n), confirmed="Invalid argument" in probe.stderr)
            if positive:
                rec["latency_s"] = first_report(d, short(n), ["route", f"Vrf_T{t}", prefix], t0)
            else:
                time.sleep(NEGATIVE_WATCH)
                rec["false_reports"] = any_report(d, t0)
            nsip(leaf(n), "route", "del", "blackhole", prefix, "vrf", f"Vrf_T{t}", "metric", "1", check=False)
            raw.write(json.dumps(rec) + "\n")

            # SAI route-create failure
            rec = {**base, "fib": "asic", "trial": i, "positive": positive, "clean": wait_clean(d)}
            time.sleep(rng.uniform(0, 10 if d.condition == "poll10" else 2))
            s = rng.choice(SONIC)
            prefix = f"10.203.{150 + i}.0/24"
            hits = sai_faults(leaf(s))
            sai_config(leaf(s), target_api="route", prefix=prefix if positive else UNUSED_PREFIX)
            t0 = time.monotonic()
            advertise(3, 3, prefix)
            rec.update(leaf=short(s))
            if positive:
                rec["latency_s"] = first_report(d, short(s), ["route", "Vrf_T3", prefix], t0)
                rec["confirmed"] = sai_faults(leaf(s)) > hits and not asic_route(leaf(s), prefix)
            else:
                time.sleep(NEGATIVE_WATCH)
                rec["false_reports"] = any_report(d, t0)
                rec["confirmed"] = sai_faults(leaf(s)) == hits and bool(asic_route(leaf(s), prefix))
            sai_clear(leaf(s))
            time.sleep(2)
            withdraw(3, 3, prefix)
            raw.write(json.dumps(rec) + "\n")


def cpu_window(d: Daemon, groups: dict, seconds: float, churn: bool, rng: random.Random) -> dict:
    d0 = sum(cpu_s(p) for p in d.pids)
    g0 = {g: sum(cpu_s(p) for p in pids) for g, pids in groups.items()}
    t0 = time.monotonic()
    if churn:
        i = 0
        while time.monotonic() - t0 < seconds:
            prefix = f"10.204.{100 + i % 100}.0/24"
            advertise(3, 4, prefix)
            time.sleep(rng.uniform(0.5, 1.5))
            withdraw(3, 4, prefix)
            time.sleep(rng.uniform(0.5, 1.5))
            i += 1
    else:
        time.sleep(seconds)
    wall = time.monotonic() - t0
    out = {f"{g}_cpu_pct": round(100 * (sum(cpu_s(p) for p in pids) - g0[g]) / wall, 1)
           for g, pids in groups.items()}
    if d.pids:
        out["detector_cpu_pct"] = round(100 * (sum(cpu_s(p) for p in d.pids) - d0) / wall, 1)
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--sizes", default="0,2000,5000")
    ap.add_argument("--conditions", default=",".join(CONDITIONS))
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--faults", type=int, default=5, help="positive and negative trials per FIB type")
    ap.add_argument("--idle", type=float, default=60.0)
    ap.add_argument("--seed", type=int, default=21)
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    rng = random.Random(args.seed)
    reset_lab()
    raw = (args.out / "scale_faults.jsonl").open("a", buffering=1)
    summary = (args.out / "scale.jsonl").open("a", buffering=1)
    groups = {"bgpd": pids_of("bgpd", FRR + SONIC), "redis": pids_of("redis-server", SONIC)}
    installed = 0
    try:
        for size in [int(s) for s in args.sizes.split(",")]:
            if size > installed:
                set_routes(installed, size, True)
            elif size < installed:
                set_routes(size, installed, False)
            installed = size
            converge_s, counts = wait_converged(size)
            time.sleep(30)
            for rep in range(args.reps):
                for condition in rng.sample(args.conditions.split(","), len(args.conditions.split(","))):
                    load = wait_quiet(1200)
                    d = NoDetector() if condition == "off" else Daemon(args.out / f"n{size}", condition)
                    try:
                        time.sleep(WARMUP)
                        rec = {"size": size, "rep": rep, "condition": condition, "load_before": load,
                               "converged": all(c == size for c in counts.values()),
                               "converge_wait_s": round(converge_s, 1)}
                        if condition != "off":
                            rec["clean_before_idle"] = wait_clean(d)
                        rec["idle"] = cpu_window(d, groups, args.idle, False, rng)
                        if d.pids:
                            rec["rss_mib"] = round(sum(rss_mib(p) for p in d.pids), 1)
                        rec["churn"] = cpu_window(d, groups, 30.0, True, rng)
                        if condition != "off":
                            if condition.startswith("poll"):
                                reads = [r for n in FRR + SONIC for r in poll_reads(d, short(n))]
                                rec["poll_read_ms_median"] = round(1000 * sorted(
                                    r["done"] - r["start"] for r in reads)[len(reads) // 2], 1)
                                rec["poll_overruns"] = sum(max(
                                    (r.get("overruns", 0) for r in poll_reads(d, short(n))), default=0)
                                    for n in FRR + SONIC)
                            else:
                                sts = [json.loads((d.dir / f"{short(n)}.status.json").read_text())
                                       for n in FRR + SONIC]
                                rec["eval_ms_max"] = round(max(s["eval_ms_max"] for s in sts), 1)
                                rec["keys_per_leaf"] = [s["expected"] for s in sts]
                                rec["drift_keys"] = sum(s["drift_keys"] for s in sts)
                            fault_trials(d, rng, args.faults, raw,
                                         {"size": size, "rep": rep, "condition": condition})
                        rec["load_after"] = os.getloadavg()[0]
                        summary.write(json.dumps(rec) + "\n")
                    finally:
                        d.stop()
                    print(f"size {size} rep {rep} {condition} done", flush=True)
    finally:
        if installed:
            set_routes(0, installed, False)
        for n in SONIC:
            sai_clear(leaf(n))


if __name__ == "__main__":
    main()
