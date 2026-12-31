#!/usr/bin/env python3
"""Sensitivity of the decision rule to (W, D, T): replay the unmodified Engine over --trace logs.

    python3 scripts/sensitivity.py --results results/v6

For each --source (daemon = the incremental sidecars, daemon_full = the full-read ones):
1. Validation: replay with the daemon's own W/D/T, for every variant it ran, and compare trial by
   trial and alert by alert with what that process raised live.
2. Grid: replay the "full" rule for every (W, D, T) and score it with the rules of analyze_v6.py.

Replay: one Engine per leaf; step() at every trace time and evaluate() at every next_deadline()
in between, with the state held constant. Two properties of the live daemon that the trace does
not record are emulated:
* read delay: a deadline or resync is evaluated x s late, or by the next trace record if that
  comes sooner (the daemon reads the state before it evaluates, so a change found by that read
  pre-empts the alert). Default x: the leaf's live evaluation time per bgpd read (status.json).
* periodic resync: the state is also evaluated every resync period (matters for the liveness
  rule, whose result depends on the evaluation instant).
--read-delay 0 --resync 0 gives the plain "trace times and deadlines" replay.

The trace only holds what the live daemon read. Rows with D below the live D ("extrapolated")
would have needed reads that never happened; their false-alert counts depend on the read delay.
"""
from __future__ import annotations

import argparse
import itertools
import json
import os
import statistics
import sys
from concurrent.futures import ProcessPoolExecutor
from functools import lru_cache
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "scripts")]

import analyze_v6  # noqa: E402
from src.daemon.engine import Engine  # noqa: E402

# As in src/daemon/__main__.py, which cannot be imported without the lab's dependencies.
VARIANTS = {"full": {}, "no_history": {"history": False}, "no_liveness": {"liveness": False},
            "fast": {"history": False, "debounce": 0.1}}
CONTROL_DRIVEN = {"fib_stall", "pipeline_stall", "sai_failure"}
EPS = 1e-6  # evaluate just after a deadline: (t + D) - t can round to less than D
SETTLED = 60.0  # replayed time after the last trace record; longer than any W + D or T
RESYNC = {"full": 2.0, "incremental": 30.0}  # src/daemon/service.py DEFAULT_RESYNC


def frozen(x):
    return tuple(map(frozen, x)) if isinstance(x, list) else x


def parse_trace(rows) -> list:
    """(t, expected changes, observed changes) per trace line; None removes the key."""
    return [(r["t"],
             {frozen(k): None if v is None else frozenset(map(frozen, v)) for k, v in r["expected"]},
             {frozen(k): frozen(v) for k, v in r["observed"]}) for r in rows]


def replay(records: list, engine: Engine, read_delay: float = 0.0, resync: float = 0.0) -> list:
    """All ALERT/CLEAR events of `engine` over one leaf's parsed trace."""
    expected, observed, events = {}, {}, []
    now, delay = float("-inf"), max(read_delay, EPS)
    tick = records[0][0] + resync if records and resync else float("inf")

    def evaluate_before(until: float) -> None:
        nonlocal now, tick
        while True:
            d = engine.next_deadline(now)
            at = min(tick, float("inf") if d is None else d) + delay
            if at >= until:
                return
            now = at
            events.extend(engine.evaluate(now))
            while tick <= now:
                tick += resync

    for t, expected_changes, observed_changes in records:
        evaluate_before(t)
        for state, changes in ((expected, expected_changes), (observed, observed_changes)):
            for k, v in changes.items():
                if v is None:
                    state.pop(k, None)
                else:
                    state[k] = v
        events.extend(engine.step(expected, observed, t))
        now = t
    if records:
        evaluate_before(records[-1][0] + SETTLED)
    return events


@lru_cache(maxsize=None)
def load_traces(daemon_dir: Path) -> dict:
    return {f.name.removesuffix(".trace.jsonl"): parse_trace(analyze_v6.jl(f))
            for f in sorted(daemon_dir.glob("*.trace.jsonl"))}


def live_params(daemon_dir: Path) -> tuple:
    p = json.loads((daemon_dir / "daemon_params.json").read_text())
    return p["window"], p["debounce"], p["t_empty"]


def live_resync(daemon_dir: Path) -> float:
    p = json.loads((daemon_dir / "daemon_params.json").read_text())
    return p.get("resync") or RESYNC[p.get("mode", "full")]


def live_alerts(daemon_dir: Path, variant: str = "full") -> list:
    return [a for f in sorted(daemon_dir.glob(f"*.{variant}.alerts.jsonl"))
            for a in analyze_v6.jl(f) if a["kind"] == "ALERT"]


def replay_alerts(daemon_dir: Path, params: tuple, timing: tuple, variant: str = "full") -> list:
    """ALERTs of all leaves. timing = (read delay, resync period); None = as measured/configured live."""
    window, debounce, t_empty = params
    read_delay, resync = timing
    v = VARIANTS[variant]
    out = []
    for leaf, records in load_traces(daemon_dir).items():
        delay = read_delay
        if delay is None:
            status = json.loads((daemon_dir / f"{leaf}.status.json").read_text())
            delay = status["eval_ms_total"] / status["control_reads"] / 1000
        engine = Engine(window, v.get("debounce", debounce), t_empty, name=variant,
                        history=v.get("history", True), liveness=v.get("liveness", True))
        events = replay(records, engine, delay, live_resync(daemon_dir) if resync is None else resync)
        out += [{**e, "leaf": leaf} for e in events if e["kind"] == "ALERT"]
    return out


class AlertRun(analyze_v6.Run):
    """A campaign directory scored by analyze_v6 with the given daemon alerts only."""

    def __init__(self, path: Path, alerts: dict) -> None:
        self.path, self.alerts, self.reads, self.route_check = path, alerts, {}, {}
        # classify negatives exactly as the live analysis does (from the live daemon's traces)
        self.changes = sorted(r["t"] for f in (path / "daemon").glob("*.trace.jsonl") for r in analyze_v6.jl(f))


def score(campaign: Path, alerts: dict) -> list:
    """Per-trial latency ("" = missed) or false alert (0/1) of each entry of `alerts`."""
    run = AlertRun(campaign, alerts)
    names = run.detectors()
    if campaign.name != "flap":
        return [r for r in analyze_v6.score_trials(run) if names[0] in r]
    rows = []  # same rules as analyze_v6.summarize_flap
    for i, t in enumerate(analyze_v6.jl(campaign / "trials.jsonl")):
        if not (t["valid"] and t.get("confirmed")):
            continue
        row = {"seq": i, "class": f"flap_{t['period_s']}", "positive": t["positive"], "leaf": t["leaf"]}
        for d in names:
            if t["positive"]:
                lat = run.detection(d, t)
                row[d] = "" if lat is None else round(lat, 4)
            else:
                row[d] = int(run.false_alert(d, t))
        rows.append(row)
    return rows


def churn_keys(path: Path, alerts: list) -> set:
    meta = json.loads((path / "run_meta.json").read_text())
    return {(a["leaf"], json.dumps(a["key"])) for a in alerts
            if meta["t_start"] <= a["t_mono"] <= meta["t_end_check"]}


def churn_persisting(path: Path) -> set:
    """Keys that really diverged, as in analyze_v6.summarize_churn: still mismatched after the
    churn, or a leftover FDB entry found by check_churn_alerts.py (it only checked live alerts)."""
    meta = json.loads((path / "run_meta.json").read_text())
    keys = {(leaf, json.dumps(k)) for leaf, ks in meta.get("end_snapshot", {}).items() for k in ks}
    checks = path / "alert_checks.json"
    if checks.exists():
        keys |= {(c["leaf"], json.dumps(c["key"])) for c in json.loads(checks.read_text())
                 if c["bgp_type2_lines"] == 0 and c["fdb_entries"]}
    return keys


def unmatched(a: list, b: list, tolerance: float) -> list:
    """Alerts of `a` without an own partner in `b`: same leaf and key, within `tolerance` s."""
    free: dict = {}
    for x in b:
        free.setdefault((x["leaf"], json.dumps(x["key"])), []).append(x["t_mono"])
    out = []
    for x in sorted(a, key=lambda x: x["t_mono"]):
        times = free.get((x["leaf"], json.dumps(x["key"])), [])
        best = min(times, key=lambda t: abs(t - x["t_mono"]), default=None)
        if best is not None and abs(best - x["t_mono"]) <= tolerance:
            times.remove(best)
        else:
            out.append(x)
    return out


def validate(results: Path, source: str, timing: tuple, tolerance: float, out: Path) -> list:
    """Replay with the live W/D/T against the live alerts; returns summaries, writes the details."""
    summary, trial_rows, alert_rows = [], [], []
    for campaign, variant in itertools.product(("faults", "flap"), VARIANTS):
        daemon_dir = results / campaign / source
        if not load_traces(daemon_dir) or not list(daemon_dir.glob(f"*.{variant}.alerts.jsonl")):
            continue
        live = live_alerts(daemon_dir, variant)
        rep = replay_alerts(daemon_dir, live_params(daemon_dir), timing, variant)
        live_only, replay_only = unmatched(live, rep, tolerance), unmatched(rep, live, tolerance)
        info = {"campaign": campaign, "variant": variant, "live_alerts": len(live), "replay_alerts": len(rep),
                "matched_alerts": len(live) - len(live_only)}
        alert_rows += [{"campaign": campaign, "variant": variant, "only_in": side, "leaf": a["leaf"],
                        "key": json.dumps(a["key"]), "reason": a["reason"], "t_mono": a["t_mono"]}
                       for side, alerts in (("live", live_only), ("replay", replay_only)) for a in alerts]
        if campaign == "churn":
            a, b = churn_keys(results / campaign, live), churn_keys(results / campaign, rep)
            info.update(live_keys=len(a), replay_keys=len(b), common_keys=len(a & b))
        else:
            rows = score(results / campaign, {"live": live, "replay": rep})
            diffs, same, close = [], 0, 0
            for r in rows:
                a, b = r["daemon:live"], r["daemon:replay"]
                agree = (a != "") == (b != "") if r["positive"] else a == b
                diff = round(b - a, 4) if r["positive"] and a != "" and b != "" else ""
                same += agree
                close += agree and (diff == "" or abs(diff) <= tolerance)
                if diff != "":
                    diffs.append(diff)
                trial_rows.append({"campaign": campaign, "variant": variant, "seq": r["seq"], "class": r["class"],
                                   "positive": r["positive"], "leaf": r["leaf"], "live": a, "replay": b,
                                   "same_outcome": int(agree), "latency_diff_s": diff})
            info.update(trials=len(rows), same_outcome=same, same_outcome_and_latency=close,
                        latency_diff_median_s=round(statistics.median(diffs), 4) if diffs else "",
                        latency_diff_min_s=min(diffs, default=""), latency_diff_max_s=max(diffs, default=""))
        summary.append(info)
    for name, rows in (("", summary), ("_trials", trial_rows), ("_mismatched_alerts", alert_rows)):
        path = out / f"sensitivity_validation{name}_{source}.csv"
        path.unlink(missing_ok=True)  # write_csv writes nothing for an empty list
        analyze_v6.write_csv(path, rows)
    return summary


def grid_row(results: Path, source: str, params: tuple, timing: tuple) -> dict:
    out = dict(zip(("W", "D", "T"), params))
    faults = results / "faults"
    out["extrapolated"] = int(params[1] < live_params(faults / source)[1])
    category = {t["class"]: t["category"] for t in analyze_v6.jl(faults / "trials.jsonl")}
    rows = score(faults, {"replay": replay_alerts(faults / source, params, timing)})
    pos = [r for r in rows if r["positive"]]
    for name, categories in (("tamper", {"tamper"}), ("control", CONTROL_DRIVEN)):
        mine = [r["daemon:replay"] for r in pos if category[r["class"]] in categories]
        lats = [x for x in mine if x != ""]
        out.update({f"{name}_median_s": round(statistics.median(lats), 3) if lats else "",
                    f"{name}_detected": len(lats), f"{name}_positives": len(mine)})
    out.update(detected=sum(r["daemon:replay"] != "" for r in pos), positives=len(pos))
    for kind in ("event", "noop"):
        neg = [r for r in rows if not r["positive"] and r["neg_kind"] == kind]
        out.update({f"fp_{kind}": sum(r["daemon:replay"] for r in neg), f"neg_{kind}": len(neg)})
    # No churn column: confirmation re-reads make the trace replay unfaithful under churn (the live
    # daemon often sees the route already updated when it re-reads at the deadline).
    flap = results / "flap"
    out.update(flap_detected="", flap_positives="", flap_false="", flap_negatives="")
    if load_traces(flap / source):
        rows = score(flap, {"replay": replay_alerts(flap / source, params, timing)})
        pos = [r["daemon:replay"] for r in rows if r["positive"]]
        neg = [r["daemon:replay"] for r in rows if not r["positive"]]
        out.update(flap_detected=sum(x != "" for x in pos), flap_positives=len(pos),
                   flap_false=sum(neg), flap_negatives=len(neg))
    return out


def main() -> None:
    def floats(text: str) -> list:
        return [float(x) for x in text.split(",")]

    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--results", type=Path, default=Path("results/v6"))
    ap.add_argument("--source", default="daemon,daemon_full", help="trace directories; missing ones are skipped")
    ap.add_argument("--W", type=floats, default=[0, 0.5, 1, 2])
    ap.add_argument("--D", type=floats, default=[0.1, 0.5, 1])
    ap.add_argument("--T", type=floats, default=[3, 5])
    ap.add_argument("--read-delay", default="auto", help="seconds, or 'auto' (from status.json)")
    ap.add_argument("--resync", default="auto", help="seconds, 0 = off, or 'auto' (the live period)")
    ap.add_argument("--tolerance", type=float, default=0.25, help="latency agreement for validation (s)")
    ap.add_argument("--out", type=Path, help="default: <results>/summary")
    ap.add_argument("--jobs", type=int, default=os.cpu_count())
    args = ap.parse_args()
    out = args.out or args.results / "summary"
    timing = tuple(None if x == "auto" else float(x) for x in (args.read_delay, args.resync))
    sources = [s for s in args.source.split(",") if load_traces(args.results / "faults" / s)]
    if not sources:
        ap.error(f"no *.trace.jsonl under {args.results / 'faults'}/{{{args.source}}}")

    grid = list(itertools.product(args.W, args.D, args.T))
    cols = ("W", "D", "T", "extrapolated", "tamper_median_s", "control_median_s", "detected", "positives",
            "fp_event", "fp_noop", "flap_detected", "flap_false")
    for source in sources:
        print(f"== {source}: validation (read delay {args.read_delay}, resync {args.resync}, "
              f"tolerance {args.tolerance} s)")
        for info in validate(args.results, source, timing, args.tolerance, out):
            print("  " + " ".join(f"{k}={v}" for k, v in info.items()))
        with ProcessPoolExecutor(args.jobs) as pool:
            rows = list(pool.map(grid_row, *zip(*[(args.results, source, g, timing) for g in grid])))
        analyze_v6.write_csv(out / f"sensitivity_{source}.csv", rows)
        print(f"== {source}: grid -> {out / f'sensitivity_{source}.csv'}")
        print(" ".join(cols))
        for r in rows:
            print(" ".join(f"{r[c]!s:>{len(c)}}" for c in cols))


if __name__ == "__main__":
    main()
