"""Prefix-scale sweep: N extra EVPN type-5 /32 prefixes advertised by one FRR leaf.

For each N the daemon is started fresh and we measure evaluation time, CPU and
RSS over an idle window, plus detection latency for blackhole faults on an FRR
leaf and SAI route failures on a SONiC leaf.  Every fault is confirmed
independently (route lookup / ASIC_DB + wrapper hit count) and the lab's clean
state is recorded before each one; unclean or unconfirmed trials are excluded
from the latency summary and counted.

    python -m benchmarks.v5.run_scale --out results/scale --sizes 0,500,2000 --faults 10
"""
from __future__ import annotations

import argparse
import json
import random
import statistics
import time
from pathlib import Path

from .faults_sonic import sai_clear, sai_config, sai_faults
from .lab import FRR, SONIC, advertise, asic_db, asic_route, leaf, nsip, pid, sh, short, withdraw
from .run_convergence import Daemon, cpu_s, rss_mib
from .run_faults import reset_lab

ORIGIN, TENANT = 2, 1


def extra(i: int) -> str:
    return f"172.20.{i // 250}.{i % 250 + 1}/32"


def set_routes(start: int, stop: int, add: bool) -> None:
    """Configure/remove static routes on the origin leaf in one vtysh file."""
    lines = ["configure terminal", f"vrf Vrf_T{TENANT}"]
    lines += [f"{'' if add else 'no '}ip route {extra(i)} 10.101.0.12" for i in range(start, stop)]
    lines += ["exit-vrf"]
    sh(["docker", "exec", leaf(ORIGIN), "sh", "-c",
        "cat > /run/dpg-scale.conf <<'EOF'\n" + "\n".join(lines) + "\nEOF\nvtysh -f /run/dpg-scale.conf"],
       check=False, timeout=600)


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


def wait_converged(size: int, timeout: float = 600) -> tuple:
    t0 = time.monotonic()
    while True:
        counts = installed_counts()
        if all(c == size for c in counts.values()) or time.monotonic() - t0 > timeout:
            return time.monotonic() - t0, counts
        time.sleep(3)


def status(d: Daemon, n: int) -> dict:
    return json.loads((d.dir / f"{short(n)}.status.json").read_text())


def wait_clean(d: Daemon, timeout: float = 120) -> bool:
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        sts = [status(d, n) for n in FRR + SONIC]
        if all(s["t_mono"] > t0 and not any(s["active"].values()) and not any(s["pending"].values())
               for s in sts):
            return True
        time.sleep(0.5)
    return False


def first_alert(d: Daemon, n: int, key: list, t0: float, timeout: float = 30):
    path = d.dir / f"{short(n)}.full.alerts.jsonl"
    end = t0 + timeout
    while time.monotonic() < end:
        for line in path.read_text().splitlines():
            a = json.loads(line)
            if a["kind"] == "ALERT" and a["t_mono"] >= t0 and a["key"] == key:
                return round(a["t_mono"] - t0, 4)
        time.sleep(0.2)
    return None


def fault_trials(d: Daemon, rng: random.Random, count: int, raw, size: int) -> None:
    for i in range(count):
        rec = {"size": size, "fib": "kernel", "trial": i, "clean": wait_clean(d)}
        time.sleep(rng.uniform(0, 2))
        n, t = rng.choice([x for x in FRR if x != ORIGIN]), rng.choice([2, 3, 4])
        prefix = f"10.20{t}.{ORIGIN}.0/24"
        t0 = time.monotonic()
        nsip(leaf(n), "route", "add", "blackhole", prefix, "vrf", f"Vrf_T{t}", "metric", "1")
        probe = sh(["nsenter", "-t", str(pid(leaf(n))), "-n", "ip", "route", "get", f"10.20{t}.{ORIGIN}.1",
                    "vrf", f"Vrf_T{t}"], False)
        rec.update(leaf=short(n), confirmed="Invalid argument" in probe.stderr,
                   latency_s=first_alert(d, n, ["route", f"Vrf_T{t}", prefix], t0))
        nsip(leaf(n), "route", "del", "blackhole", prefix, "vrf", f"Vrf_T{t}", "metric", "1", check=False)
        raw.write(json.dumps(rec) + "\n")

        rec = {"size": size, "fib": "asic", "trial": i, "clean": wait_clean(d)}
        s = rng.choice(SONIC)
        prefix = f"10.203.{150 + i}.0/24"
        hits = sai_faults(leaf(s))
        sai_config(leaf(s), target_api="route", prefix=prefix)
        t0 = time.monotonic()
        advertise(3, 3, prefix)
        rec.update(leaf=short(s), latency_s=first_alert(d, s, ["route", "Vrf_T3", prefix], t0))
        rec["confirmed"] = sai_faults(leaf(s)) > hits and not asic_route(leaf(s), prefix)
        sai_clear(leaf(s))
        time.sleep(2)
        withdraw(3, 3, prefix)
        raw.write(json.dumps(rec) + "\n")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--sizes", default="0,500,2000")
    ap.add_argument("--faults", type=int, default=10)
    ap.add_argument("--idle", type=float, default=60.0)
    ap.add_argument("--seed", type=int, default=21)
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    rng = random.Random(args.seed)
    reset_lab()
    raw_path = args.out / "scale_faults.jsonl"
    raw = raw_path.open("a", buffering=1)
    summary = (args.out / "scale.jsonl").open("a", buffering=1)
    installed = 0
    try:
        for size in [int(s) for s in args.sizes.split(",")]:
            if size > installed:
                set_routes(installed, size, True)
            elif size < installed:
                set_routes(size, installed, False)
            installed = size
            converge_s, counts = wait_converged(size)
            time.sleep(15)
            d = Daemon(args.out / f"n{size}")
            try:
                clean = wait_clean(d)
                st0 = {n: status(d, n) for n in FRR + SONIC}
                c0, t0 = sum(cpu_s(p) for p in d.pids), time.monotonic()
                time.sleep(args.idle)
                c1, t1 = sum(cpu_s(p) for p in d.pids), time.monotonic()
                st1 = {n: status(d, n) for n in FRR + SONIC}
                rss = sum(rss_mib(p) for p in d.pids)
                fault_trials(d, rng, args.faults, raw, size)
                trials = [json.loads(x) for x in raw_path.read_text().splitlines()]
                for fib, leaves in (("kernel", FRR), ("asic", SONIC)):
                    evals = sum(st1[n]["evaluations"] - st0[n]["evaluations"] for n in leaves)
                    ms = sum(st1[n]["eval_ms_total"] - st0[n]["eval_ms_total"] for n in leaves)
                    mine = [x for x in trials if x["size"] == size and x["fib"] == fib]
                    used = [x for x in mine if x["clean"] and x["confirmed"]]
                    lats = [x["latency_s"] for x in used if x["latency_s"] is not None]
                    summary.write(json.dumps({
                        "extra_prefixes": size, "fib": fib,
                        "all_observers_converged": all(c == size for c in counts.values()),
                        "clean_before_idle": clean,
                        "keys_per_leaf": int(statistics.fmean(st1[n]["expected"] for n in leaves)),
                        "mean_eval_ms_idle": round(ms / max(1, evals), 1),
                        "max_eval_ms": round(max(st1[n]["eval_ms_max"] for n in leaves), 1),
                        "daemon_cpu_pct_all8_idle": round(100 * (c1 - c0) / (t1 - t0), 1),
                        "daemon_rss_mib_all8": round(rss, 1),
                        "faults_detected": f"{len(lats)}/{len(used)}",
                        "faults_excluded_unclean_or_unconfirmed": len(mine) - len(used),
                        "latency_median_s": round(statistics.median(lats), 3) if lats else None,
                        "latency_max_s": round(max(lats), 3) if lats else None,
                        "converge_wait_s": round(converge_s, 1)}) + "\n")
            finally:
                d.stop()
            print(f"size {size} done", flush=True)
    finally:
        if installed:
            set_routes(0, installed, False)
        for n in SONIC:
            sai_clear(leaf(n))


if __name__ == "__main__":
    main()
