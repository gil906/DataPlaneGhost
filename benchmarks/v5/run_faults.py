"""Run fault-injection trials against the live daemon (4 variants), per-leaf pollers
at several periods and SONiC's route_check.py.

    python -m benchmarks.v5.run_faults --out results/faults --trials 20 --seed 1

The harness only injects, verifies and heals; scoring happens offline in
scripts/analyze.py from the raw alert logs. Trial order is shuffled.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import signal
import subprocess
import sys
import time
import traceback
from pathlib import Path

from .faults import CLASSES, sai_clear
from .lab import FRR, ROOT, SONIC, dexec, leaf, sh, short, vtysh, wait_quiet
from .poller import Target

VARIANTS = "full,no_history,no_liveness,fast"
PERIODS = (1.0, 2.0, 10.0)


class Monitors:
    """The daemon (all 8 leaves), one per-leaf poller process set per period and the
    route_check runner as separate processes, plus an independent one-shot snapshot
    (harness process) used to check baselines."""

    def __init__(self, out: Path, periods, extra: list, route_check_period: float = 10.0) -> None:
        self.dir = out / "daemon"
        self.periods = list(periods)
        self.poll_dirs = {p: out / f"poller_p{p:g}" for p in self.periods}
        commands = {"daemon": ["src.daemon", "--lab", "dpg5", "--all", "--out", str(self.dir),
                               "--variants", VARIANTS, *extra]}
        # The previous design (full re-reads) runs beside the incremental one on the same trials.
        self.full_dir = out / "daemon_full"
        commands["daemon_full"] = ["src.daemon", "--lab", "dpg5", "--all", "--out", str(self.full_dir),
                                   "--mode", "full", "--variants", "full", "--bmp-port", "11020", "--trace"]
        for p in self.periods:
            commands[f"poller_p{p:g}"] = ["benchmarks.v5.poller", "--per-leaf", "--out",
                                          str(self.poll_dirs[p]), "--period", f"{p:g}"]
        if route_check_period:
            commands["route_check"] = ["benchmarks.v5.route_check_poller", "--out", str(out / "route_check"),
                                       "--period", f"{route_check_period:g}"]
        self.procs = {name: subprocess.Popen([sys.executable, "-m", *cmd], cwd=ROOT,
                                             stdout=(out / f"{name}.log").open("a"), stderr=subprocess.STDOUT)
                      for name, cmd in commands.items()}
        self.snapshot = None
        self.last_heal = time.monotonic()

    def alive(self) -> bool:
        return all(p.poll() is None for p in self.procs.values())

    def stop(self) -> None:
        for p in self.procs.values():
            p.send_signal(signal.SIGTERM)
        for p in self.procs.values():
            p.wait(timeout=60)

    def dirty(self) -> list:
        """Reasons why the lab is not in a healthy, alert-free state (empty list = healthy)."""
        reasons = []
        now = time.monotonic()
        for n in FRR + SONIC:
            g = self.full_dir / f"{short(n)}.status.json"
            st = json.loads(g.read_text()) if g.exists() else {}
            if not st.get("ready") or st["t_mono"] < max(self.last_heal, now - 5) or any(
                    st["active"].values()) or any(st["pending"].values()):
                reasons.append(f"{short(n)}: full-mode daemon not clean")
            f = self.dir / f"{short(n)}.status.json"
            if not f.exists():
                reasons.append(f"{short(n)}: no status")
                continue
            st = json.loads(f.read_text())
            if not st.get("ready") or st["t_mono"] < max(self.last_heal, now - 2):
                reasons.append(f"{short(n)}: stale/not ready")
            for v, active in st["active"].items():
                if active:
                    reasons.append(f"{short(n)}/{v}: {active[:3]}")
            if any(st["pending"].values()):
                reasons.append(f"{short(n)}: pending {st['pending']}")
        if not reasons:
            if self.snapshot is None:
                self.snapshot = [Target(n) for n in FRR + SONIC]
            for t in self.snapshot:
                try:
                    bad = t.poll()
                except Exception as exc:
                    bad = [repr(exc)]
                if bad:
                    reasons.append(f"snapshot/{t.name}: {bad[:3]}")
        return reasons

    def wait_healthy(self, timeout: float = 45.0) -> list:
        since = time.monotonic()
        while True:
            reasons = self.dirty()
            if not reasons:
                return []
            if time.monotonic() - since > timeout:
                return reasons
            time.sleep(0.5)

    def last_record(self, period: float, name: str):
        path = self.poll_dirs[period] / f"{name}.jsonl"
        if not path.exists():
            return None
        for line in reversed(path.read_bytes()[-65536:].splitlines()):
            try:
                return json.loads(line)
            except ValueError:
                continue
        return None

    def cycle_after(self, t: float, timeout: float = 30.0) -> bool:
        """True once every poller has completed a read of every leaf that started after `t`."""
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if all((r := self.last_record(p, short(n))) and r["start"] > t
                   for p in self.periods for n in FRR + SONIC):
                return True
            time.sleep(0.3)
        return False


def reset_lab() -> None:
    """Undo any leftover fault state (used only after a failed trial)."""
    for n in FRR + SONIC:  # a spine session left shut down by an interrupted NHG trial
        for spine in range(1, 5):
            vtysh(leaf(n), "conf t", f"router bgp {65100 + n}", f"no neighbor 10.0.{spine}.{2 * n - 2} shutdown",
                  check=False)
    for n in FRR:
        dexec(leaf(n), "kill -CONT $(pidof watchfrr zebra)", check=False)
    for n in SONIC:
        dexec(leaf(n), "pkill -CONT -x orchagent", check=False)
        sai_clear(leaf(n))


def run_trial(mon: Monitors, cls, rng: random.Random, seq: int, positive: bool) -> dict:
    fault = cls(rng, seq)
    rec = {"class": cls.name, "category": cls.category, "positive": positive, "seq": seq,
           "leaf": short(fault.n), "valid": True}
    injected = False
    try:
        if not fault.prepare():
            rec.update(valid=False, exclusion="prepare failed")
            reset_lab()
            return rec
        rec["load_before"] = wait_quiet(120)
        dirty = mon.wait_healthy()
        if dirty:
            rec.update(valid=False, exclusion="baseline not healthy", dirty=dirty[:10])
            reset_lab()
            return rec
        jitter = rng.uniform(0, 10)
        time.sleep(jitter)
        rec["jitter_s"] = round(jitter, 3)
        rec["t0"] = time.monotonic()
        rec["t0_wall"] = time.time()
        injected = True
        fault.inject(positive)
        rec["t_injected"] = time.monotonic()
        ok, detail = fault.confirm(positive)
        rec.update(confirmed=ok, confirm=detail, t_confirmed=time.monotonic())
        time.sleep(max(0.0, rec["t0"] + fault.obs_s - time.monotonic()))
        rec["poller_cycle_after_fault"] = mon.cycle_after(rec["t0"])
        rec["t_end"] = time.monotonic()
        rec["load_after"] = os.getloadavg()[0]
        if fault.category == "tamper":
            rec["confirmed_at_end"], rec["confirm_end"] = fault.confirm(positive)
    except Exception as exc:
        rec.update(valid=False, exclusion=f"harness error: {exc!r}", trace=traceback.format_exc()[-1500:])
    finally:
        rec["params"] = fault.params()
        rec["affected"] = fault.affected
        if injected:
            try:
                fault.heal(positive)
            except Exception as exc:
                rec["heal_error"] = repr(exc)
                reset_lab()
        rec["t_healed"] = time.monotonic()
        mon.last_heal = rec["t_healed"]
    return rec


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--trials", type=int, default=20, help="per class and polarity")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--classes", default=",".join(CLASSES))
    ap.add_argument("--periods", default=",".join(f"{p:g}" for p in PERIODS), help="poller periods (s)")
    ap.add_argument("--daemon-arg", action="append", default=[])
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    rng = random.Random(args.seed)
    plan = []
    for name in args.classes.split(","):
        for positive in ([True, False] if CLASSES[name].has_positive else [False]):
            plan += [(name, positive)] * args.trials
    rng.shuffle(plan)
    (args.out / "run_meta.json").write_text(json.dumps(
        {"seed": args.seed, "trials_per_polarity": args.trials, "planned": len(plan),
         "poll_periods_s": [float(p) for p in args.periods.split(",")], "variants": VARIANTS, "started_wall": time.time(),
         "classes": {n: {"description": CLASSES[n].description, "category": CLASSES[n].category}
                     for n in args.classes.split(",")}}, indent=1))
    mon = Monitors(args.out, [float(p) for p in args.periods.split(",")], args.daemon_arg)
    out = (args.out / "trials.jsonl").open("a", buffering=1)
    try:
        time.sleep(8)
        for i, (name, positive) in enumerate(plan):
            if not mon.alive():
                raise RuntimeError("daemon or poller exited")
            rec = run_trial(mon, CLASSES[name], rng, i, positive)
            out.write(json.dumps(rec, default=str) + "\n")
            print(f"{i + 1}/{len(plan)} {name} {'pos' if positive else 'neg'} {rec['leaf']} "
                  f"valid={rec['valid']} confirmed={rec.get('confirmed')} {rec.get('exclusion', '')}", flush=True)
    finally:
        reset_lab()
        mon.stop()
        if "sonic_sai_nhg" in args.classes.split(","):  # before the next redeploy loses it
            sh([sys.executable, str(ROOT / "scripts/nhg_leak_snapshot.py"),
                str(args.out / "nhg_leak_snapshot.json")], check=False, timeout=300)


if __name__ == "__main__":
    main()
