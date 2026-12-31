#!/usr/bin/env python3
"""Score the short-lived fault experiment (benchmarks/v5/run_transient.py) from raw files only.

    python scripts/analyze_transient.py [--run results/transient] [--out <run>/summary]

Detectors: the daemon variants found in the alert files (daemon:<variant>) and, for
every poller period, a single-read alarm (poller:P<p>/single) and an alarm after two
consecutive reads that share a key (poller:P<p>/confirm2), both derived offline
from the same reads.

Scoring rules (times are time.monotonic on the one host; t_start is when the
mismatch begins: netlink request for tamper, target bgpd has the route for stalls)
 * Positive trial, daemon: ALERT on the target leaf, on an affected key, whose
   data-plane read overlaps the fault (t_obs <= t_fixed and t_mono >= t_start),
   the same rule as for pollers. Latency = alert t_mono - t_start. An alert from a
   read that started after the data plane was correct again is "late".
 * Positive trial, poller: a read of the target leaf that reports an affected key
   and overlaps the fault (start <= t_fixed and done >= t_start), where t_fixed is
   when the harness saw the data plane correct again. confirm2 needs two
   consecutive such reads. Latency = done of the deciding read - t_start.
 * Control trial (same BGP change, nothing stopped): false alarm = an alarm on an
   affected key of the target leaf raised/completed in [t_inject, t_window_end];
   "anywhere" = any key on any leaf in the same interval. Same interval for all
   detectors.
 * Invalid trials (see run_transient.judge) are excluded and counted. A poller
   without a successful read on the target leaf both before and after the fault
   is "gap" for that trial and excluded for that detector only.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import statistics
from bisect import bisect_left, bisect_right
from collections import defaultdict
from pathlib import Path

REFERENCE = "daemon:full"


# ------------------------------------------------------------- pure functions
def wilson(k: int, n: int, z: float = 1.959964) -> tuple:
    if n == 0:
        return None, None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact McNemar test on the discordant counts b and c."""
    n = b + c
    if n == 0:
        return 1.0
    return min(1.0, 2 * sum(math.comb(n, i) for i in range(min(b, c) + 1)) / 2 ** n)


def keys_of(read: dict, affected: list | None, absent: bool = False) -> set:
    """Mismatching keys of one poller read, restricted to the affected key patterns and,
    if `absent`, to keys missing from the data plane."""
    keys = read.get("mismatch", [])
    return {tuple(k) for k, v in zip(keys, read.get("observed") or [None] * len(keys))
            if (affected is None or any(k[:len(p)] == p for p in affected)) and not (absent and v is not None)}


def poll_alarm(reads: list, affected: list | None, confirm: int, absent: bool = False):
    """`reads`: consecutive-in-time reads of one leaf inside the scoring interval.
    Returns the completion time of the read that raises the alarm, or None."""
    if confirm == 1:
        return next((r["done"] for r in reads if keys_of(r, affected, absent)), None)
    for a, b in zip(reads, reads[1:]):
        if b["cycle"] == a["cycle"] + 1 and keys_of(a, affected, absent) & keys_of(b, affected, absent):
            return b["done"]
    return None


class Reads:
    """Reads of one poller process (sequential, so start and done are both increasing)."""

    def __init__(self, rows: list) -> None:
        self.rows = rows
        self.starts = [r["start"] for r in rows]
        self.dones = [r["done"] for r in rows]

    def overlapping(self, lo: float, hi: float) -> list:
        """Reads ending at or after lo whose data-plane read began at or before hi
        (the daemon's rule: t_mono >= lo and t_obs <= hi)."""
        return [r for r in self.rows[bisect_left(self.dones, lo):bisect_right(self.starts, hi)]
                if r.get("t_data", r["start"]) <= hi]

    def completed_in(self, lo: float, hi: float) -> list:
        return self.rows[bisect_left(self.dones, lo):bisect_right(self.dones, hi)]

    def brackets(self, lo: float, hi: float) -> bool:
        """A successful read finished before lo and another one started at or after hi."""
        return (any("error" not in r for r in self.rows[:bisect_right(self.dones, lo)][-5:])
                and any("error" not in r for r in self.rows[bisect_left(self.starts, hi):][:5]))


def score_daemon(trial: dict, alerts: dict) -> dict:
    """`alerts`: {leaf: [ALERT records of one variant]}."""
    mine = [a for a in alerts.get(trial["leaf"], [])
            if any(a["key"][:len(p)] == p for p in trial["affected"])]
    target = [a["t_mono"] for a in mine]
    t0, end = trial["t_start"], trial["t_window_end"]
    pre = any(trial["t_healthy"] <= t < trial["t_inject"] for t in target)
    if not trial["positive"]:
        lo = trial["t_inject"]
        hits = sorted(t for t in target if lo <= t <= end)
        anywhere = any(lo <= a["t_mono"] <= end for rows in alerts.values() for a in rows)
        return {"detected": bool(hits), "latency": hits[0] - t0 if hits else None, "late": False,
                "anywhere": anywhere, "pre_alarm": pre, "gap": False}
    # a stall leaves the new key absent: an "unexpected entry" report is a stale-intent artifact
    stall = trial.get("category") == "fib_stall"
    during = [a for a in mine if a["t_mono"] >= t0 and a.get("t_obs", a["t_mono"]) <= trial["t_fixed"]
              and not (stall and a.get("observed") is not None)]
    hits = sorted(a["t_mono"] for a in during)
    late = not hits and any(t0 <= t <= end for t in target)
    return {"detected": bool(hits), "latency": hits[0] - t0 if hits else None, "late": late,
            "anywhere": None, "pre_alarm": pre, "gap": False}


def score_poller(trial: dict, reads: dict, confirm: int) -> dict:
    """`reads`: {leaf: Reads} of one poller period."""
    mine = reads.get(trial["leaf"], Reads([]))
    t0, end, affected = trial["t_start"], trial["t_window_end"], trial["affected"]
    pre = poll_alarm(mine.completed_in(trial["t_healthy"], trial["t_inject"]), affected, confirm) is not None
    if trial["positive"]:
        at = poll_alarm(mine.overlapping(t0, trial["t_fixed"]), affected, confirm,
                        absent=trial.get("category") == "fib_stall")
        anywhere, gap = None, not mine.brackets(t0, trial["t_fixed"])
    else:
        lo = trial["t_inject"]
        at = poll_alarm(mine.completed_in(lo, end), affected, confirm)
        anywhere = any(poll_alarm(r.completed_in(lo, end), None, confirm) is not None for r in reads.values())
        gap = not mine.brackets(lo, trial["t_fixed"])
    return {"detected": at is not None, "latency": None if at is None else at - t0, "late": False,
            "anywhere": anywhere, "pre_alarm": pre, "gap": gap}


def paired(scores: list, detector: str, reference: str = REFERENCE) -> dict:
    """McNemar counts over trials (dicts detector -> score) usable for both detectors."""
    pairs = [(s[reference]["detected"], s[detector]["detected"]) for s in scores
             if reference in s and detector in s and not s[reference]["gap"] and not s[detector]["gap"]]
    b = sum(1 for r, o in pairs if r and not o)
    c = sum(1 for r, o in pairs if o and not r)
    return {"pairs": len(pairs), "both": sum(1 for r, o in pairs if r and o), "reference_only": b,
            "other_only": c, "neither": sum(1 for r, o in pairs if not r and not o),
            "p_exact": mcnemar_exact(b, c)}


# ------------------------------------------------------------- raw files
def read_jsonl(path: Path) -> list:
    rows = []
    for line in path.read_text().splitlines() if path.exists() else []:
        try:
            rows.append(json.loads(line))
        except ValueError:
            pass  # torn line of an interrupted run
    return rows


def load_session(path: Path) -> tuple:
    """({variant: {leaf: ALERTs}}, {period label: {leaf: Reads}})"""
    daemon: dict = defaultdict(dict)
    for sub, prefix in (("daemon", ""), ("daemon_full", "fullread-")):
        for f in (path / sub).glob("*.alerts.jsonl"):
            leaf_name, variant = f.name.split(".")[:2]
            daemon[prefix + variant][leaf_name] = [a for a in read_jsonl(f) if a["kind"] == "ALERT"]
    pollers = {}
    for d in path.glob("poller_p*"):
        if d.is_dir():
            pollers["P" + d.name.removeprefix("poller_p")] = {
                f.stem: Reads(read_jsonl(f)) for f in d.glob("*.jsonl")}
    return daemon, pollers


def score_session(trials: list, daemon: dict, pollers: dict) -> list:
    out = []
    for t in trials:
        s = {f"daemon:{v}": score_daemon(t, alerts) for v, alerts in daemon.items()}
        for label, reads in pollers.items():
            s[f"poller:{label}/single"] = score_poller(t, reads, 1)
            s[f"poller:{label}/confirm2"] = score_poller(t, reads, 2)
        out.append(s)
    return out


def poller_cost(sessions: list) -> list:
    acc: dict = defaultdict(lambda: {"cpu": 0.0, "reads": 0, "errors": 0, "overruns": 0,
                                     "leaf_wall": defaultdict(float), "durations": []})
    for _daemon, pollers in sessions:
        for label, leaves in pollers.items():
            a = acc[label]
            for name, reads in leaves.items():
                rows = reads.rows
                if len(rows) < 2:
                    continue
                a["cpu"] += rows[-1]["cpu_s"] - rows[0]["cpu_s"]
                a["leaf_wall"][name] += rows[-1]["done"] - rows[0]["done"]
                a["reads"] += len(rows) - 1
                a["errors"] += sum("error" in r for r in rows)
                a["overruns"] += rows[-1]["overruns"]
                a["durations"] += [r["done"] - r["start"] for r in rows]
    out = []
    for label, a in sorted(acc.items()):
        if not a["reads"]:
            continue
        d = sorted(a["durations"])
        wall = statistics.mean(a["leaf_wall"].values())
        out.append({"poller": label, "reads": a["reads"], "cpu_s_per_read": a["cpu"] / a["reads"],
                    "cpu_pct_of_one_core_all_leaves": 100 * a["cpu"] / wall,
                    "read_s_median": statistics.median(d), "read_s_p95": d[int(0.95 * (len(d) - 1))],
                    "overruns": a["overruns"], "errors": a["errors"]})
    return out


def daemon_cost(records: list) -> list:
    """CPU of the 8 daemon sidecars between the first and last trial of each session."""
    by_session: dict = defaultdict(list)
    for r in records:
        if "daemon_cpu_s" in r:
            by_session[r["session"]].append((r["t_window_end"], r["daemon_cpu_s"]))
    cpu = wall = 0.0
    for samples in by_session.values():
        samples.sort()
        wall += samples[-1][0] - samples[0][0]
        cpu += samples[-1][1] - samples[0][1]
    return [{"sessions": len(by_session), "wall_s": wall,
             "cpu_pct_of_one_core_all_leaves": 100 * cpu / wall}] if wall else []


def summary_rows(items: list) -> list:
    """`items`: (trial, scores). One row per role x class x duration x detector, plus pooled."""
    groups: dict = defaultdict(list)
    for t, s in items:
        role = "positive" if t["positive"] else "control"
        for cls in (t["class"], "all", t.get("category")):
            if cls is None:
                continue
            for detector, score in s.items():
                groups[(role, cls, t["d"], detector)].append(score)
    rows = []
    for (role, cls, d, detector), scores in sorted(groups.items()):
        usable = [s for s in scores if not s["gap"]]
        n, k = len(usable), sum(s["detected"] for s in usable)
        lo, hi = wilson(k, n)
        lat = [s["latency"] for s in usable if s["detected"]]
        rows.append({"role": role, "class": cls, "d_s": d, "detector": detector, "trials": n,
                     "alarms": k, "rate": k / n if n else None, "ci95_lo": lo, "ci95_hi": hi,
                     "median_latency_s": statistics.median(lat) if lat and role == "positive" else None,
                     "late_only": sum(s["late"] for s in usable) if role == "positive" else None,
                     "alarm_anywhere": sum(bool(s["anywhere"]) for s in usable)
                     if role == "control" else None,
                     "pre_injection_alarms": sum(s["pre_alarm"] for s in usable), "gaps": len(scores) - n})
    return rows


def duration_rows(trials: list) -> list:
    """Measured mismatch duration t_fixed - t_start (controls: convergence time)."""
    groups: dict = defaultdict(list)
    for t in trials:
        groups[("positive" if t["positive"] else "control", t["class"], t["d"])].append(t)
    rows = []
    for (role, cls, d), ts in sorted(groups.items()):
        true = sorted(t["t_fixed"] - t["t_start"] for t in ts)
        # stalls: t_start is when the harness saw bgpd's route, which arrived after t_bgp_last_absent
        upper = [t["t_fixed"] - t.get("t_bgp_last_absent", t["t_start"]) for t in ts]
        rows.append({"role": role, "class": cls, "d_s": d, "trials": len(ts),
                     "commanded_s_median": statistics.median(t["t_end"] - t["t_start"] for t in ts),
                     "true_s_median": statistics.median(true), "true_s_min": true[0],
                     "true_s_p95": true[int(0.95 * (len(true) - 1))], "true_s_max": true[-1],
                     "true_upper_s_median": statistics.median(upper)})
    return rows


def mcnemar_rows(items: list) -> list:
    groups: dict = defaultdict(list)
    for t, s in items:
        if t["positive"]:
            groups[(t["class"], t["d"])].append(s)
            groups[("all", t["d"])].append(s)
            if t.get("category"):
                groups[(t["category"], t["d"])].append(s)
    rows = []
    for (cls, d), scores in sorted(groups.items()):
        for detector in sorted({k for s in scores for k in s
                                if k.startswith("poller:") or k == "daemon:fullread-full"}):
            rows.append({"class": cls, "d_s": d, "reference": REFERENCE, "other": detector,
                         **paired(scores, detector)})
    return rows


def write_csv(path: Path, rows: list) -> None:
    if not rows:
        return
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, list(rows[0]))
        w.writeheader()
        w.writerows({k: round(v, 4) if isinstance(v, float) else v for k, v in r.items()} for r in rows)


def analyze(run: Path, out: Path) -> dict:
    records = read_jsonl(run / "trials.jsonl")
    valid = {r["trial_id"]: r for r in records if r.get("valid")}
    excluded: dict = defaultdict(int)
    for r in records:
        if not r.get("valid"):
            excluded[f"{r['class']} d={r['d']:g}: {r.get('exclusion', 'unknown')[:60]}"] += 1
    by_session: dict = defaultdict(list)
    for r in valid.values():
        by_session[r["session"]].append(r)

    sessions, items = [], []
    for sid in sorted(p.name for p in (run / "sessions").iterdir()):
        daemon, pollers = load_session(run / "sessions" / sid)
        sessions.append((daemon, pollers))
        trials = by_session.pop(sid, [])
        items += zip(trials, score_session(trials, daemon, pollers))
    if by_session:
        raise SystemExit(f"detector logs missing for sessions {sorted(by_session)}")

    out.mkdir(parents=True, exist_ok=True)
    trial_rows = [{"trial_id": t["trial_id"], "session": t["session"], "class": t["class"],
                   "positive": t["positive"], "d_s": t["d"], "leaf": t["leaf"],
                   "true_duration_s": t["t_fixed"] - t["t_start"], "loadavg": t.get("loadavg"),
                   "detector": det, **score} for t, s in items for det, score in s.items()]
    tables = {"summary": summary_rows(items), "durations": duration_rows([t for t, _s in items]),
              "mcnemar": mcnemar_rows(items), "poller_cost": poller_cost(sessions),
              "daemon_cost": daemon_cost(records)}
    write_csv(out / "trials_scored.csv", trial_rows)
    for name, rows in tables.items():
        write_csv(out / f"{name}.csv", rows)
    meta = run / "run_meta.json"
    result = {"run_meta": json.loads(meta.read_text()) if meta.exists() else None,
              "records": len(records), "valid_trials": len(valid), "excluded_records": dict(excluded),
              **tables}
    (out / "summary.json").write_text(json.dumps(result, indent=1))
    return result


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", type=Path, default=Path("results/transient"))
    ap.add_argument("--out", type=Path)
    args = ap.parse_args()
    out = args.out or args.run / "summary"
    result = analyze(args.run, out)
    print(f"{result['valid_trials']} valid trials of {result['records']} records; "
          f"excluded: {result['excluded_records']}")
    for r in result["summary"]:
        if r["class"] == "all":
            latency = "-" if r["median_latency_s"] is None else f"{r['median_latency_s']:.2f}"
            print(f"{r['role']:8} d={r['d_s']:<4} {r['detector']:24} {r['alarms']}/{r['trials']} "
                  f"latency={latency}")
    print(f"written to {out}")


if __name__ == "__main__":
    main()
