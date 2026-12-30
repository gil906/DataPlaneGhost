"""Run fault-injection trials against the live daemon (3 variants) and the 10 s poller.

    python -m benchmarks.v5.run_faults --out results/faults --trials 20 --seed 1

The harness only injects, verifies and heals; scoring happens offline in
scripts/analyze.py from the raw alert logs. Trial order is shuffled.
"""
from __future__ import annotations

import argparse
import json
import random
import signal
import subprocess
import sys
import time
import traceback
from pathlib import Path

from .faults import CLASSES, sai_clear
from .lab import FRR, ROOT, SONIC, dexec, leaf, short
from .poller import Target

VARIANTS = "full,no_history,no_liveness"


class Monitors:
    """The daemon (all 8 leaves) and the poller as separate processes, plus an
    independent one-shot snapshot (harness process) used to check baselines."""

    def __init__(self, out: Path, poll_period: float, extra: list) -> None:
        self.dir = out / "daemon"
        self.poll_file = out / "poller.jsonl"
        self.daemon = subprocess.Popen(
            [sys.executable, "-m", "src.daemon", "--lab", "dpg5", "--all", "--out", str(self.dir),
             "--variants", VARIANTS, *extra], cwd=ROOT, stdout=(out / "daemon.log").open("a"),
            stderr=subprocess.STDOUT)
        self.poller = subprocess.Popen(
            [sys.executable, "-m", "benchmarks.v5.poller", "--out", str(self.poll_file),
             "--period", str(poll_period)], cwd=ROOT, stdout=(out / "poller.log").open("a"),
            stderr=subprocess.STDOUT)
        self.snapshot = None
        self.last_heal = time.monotonic()

    def alive(self) -> bool:
        return self.daemon.poll() is None and self.poller.poll() is None

    def stop(self) -> None:
        for p in (self.daemon, self.poller):
            p.send_signal(signal.SIGTERM)
        for p in (self.daemon, self.poller):
            p.wait(timeout=30)

    def dirty(self) -> list:
        """Reasons why the lab is not in a healthy, alert-free state (empty list = healthy)."""
        reasons = []
        now = time.monotonic()
        for n in FRR + SONIC:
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

    def last_cycle(self):
        if not self.poll_file.exists():
            return None
        lines = self.poll_file.read_bytes().splitlines()
        return json.loads(lines[-1]) if lines else None

    def wait_healthy(self, timeout: float = 45.0) -> list:
        since = time.monotonic()
        while True:
            reasons = self.dirty()
            if not reasons:
                return []
            if time.monotonic() - since > timeout:
                return reasons
            time.sleep(0.5)

    def cycle_after(self, t: float, timeout: float = 25.0) -> bool:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            last = self.last_cycle()
            if last and last["start"] > t:
                return True
            time.sleep(0.5)
        return False


def reset_lab() -> None:
    """Undo any leftover fault state (used only after a failed trial)."""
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
    ap.add_argument("--poll-period", type=float, default=10.0)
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
         "poll_period_s": args.poll_period, "variants": VARIANTS, "started_wall": time.time(),
         "classes": {n: {"description": CLASSES[n].description, "category": CLASSES[n].category}
                     for n in args.classes.split(",")}}, indent=1))
    mon = Monitors(args.out, args.poll_period, args.daemon_arg)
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


if __name__ == "__main__":
    main()
