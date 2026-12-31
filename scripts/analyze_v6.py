#!/usr/bin/env python3
"""Score the v6 campaign from raw logs only.

    python scripts/analyze_v6.py --results results/v6

Detection rules (same for every run):
* daemon variant: an ALERT on the target leaf for an affected key with t_mono in [t0, t_end];
* poller, period P: a read of the target leaf that starts in [t0, t_end] and reports an
  affected key; "x2" additionally needs the previous read of that leaf to report it;
* route_check (SONiC route keys only): a run on the target leaf that starts in [t0, t_end]
  and reports the affected prefix;
* a negative-control false alert is any alert, on any leaf and key, inside [t0, t_end].
Latency is measured from t0 (start of the injection command) to the alert, or to the end
of the reporting read.
"""
from __future__ import annotations

import argparse
import bisect
import csv
import json
import random
import statistics
from collections import defaultdict
from pathlib import Path

VARIANTS = ("full", "no_history", "no_liveness", "fast")
PERIODS = (1, 2, 10)
NOOP_NEGATIVES = {"frr_blackhole", "frr_nexthop_rewrite", "frr_fdb_rewrite", "frr_rmac_rewrite",
                  "frr_partial_ecmp", "frr_vrf_leak", "frr_selfheal_delete"}


def jl(path: Path) -> list:
    out = []
    if path.exists():
        for line in path.read_text().splitlines():
            if line.strip():
                out.append(json.loads(line))
    return out


def wilson(k: int, n: int, z: float = 1.959964) -> tuple:
    if not n:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / d
    return (max(0.0, centre - half), min(1.0, centre + half))


def write_csv(path: Path, rows: list) -> None:
    if not rows:
        return
    cols = list(dict.fromkeys(c for r in rows for c in r))
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)


def matches(key: list, patterns: list) -> bool:
    return any(key[:len(p)] == p for p in patterns)


class Run:
    """All detector outputs of one campaign directory."""

    def __init__(self, path: Path) -> None:
        self.path = path
        # times of every expected/observed change the daemon saw, on any leaf (--trace runs)
        self.changes = sorted(r["t"] for f in (path / "daemon").glob("*.trace.jsonl") for r in jl(f))
        self.alerts = {v: [] for v in VARIANTS}
        for v in VARIANTS:
            for f in sorted((path / "daemon").glob(f"*.{v}.alerts.jsonl")):
                self.alerts[v] += [a for a in jl(f) if a["kind"] == "ALERT"]
        full = []
        for f in sorted((path / "daemon_full").glob("*.full.alerts.jsonl")):
            full += [a for a in jl(f) if a["kind"] == "ALERT"]
        if (path / "daemon_full").is_dir():
            self.alerts["fullread"] = full
        self.reads = {}  # period -> leaf -> reads sorted by start
        for p in PERIODS:
            d = path / f"poller_p{p}"
            if d.is_dir():
                self.reads[p] = {f.stem: sorted((r for r in jl(f) if "mismatch" in r), key=lambda r: r["start"])
                                 for f in d.glob("leaf-*.jsonl")}
        rc = path / "route_check"
        self.route_check = {f.name.split(".")[0]: jl(f) for f in rc.glob("*.route_check.jsonl")} \
            if rc.is_dir() else {}

    def detectors(self) -> list:
        out = [f"daemon:{v}" for v in self.alerts]
        for p in self.reads:
            out += [f"poll:{p}", f"poll2:{p}"]
        if self.route_check:
            out.append("route_check")
        return out

    def poll_hits(self, period: int, leaf: str, t0: float, t1: float, confirm: int,
                  finished: bool = False) -> list:
        """(done, key) for every read starting in [t0, t1] that reports a key (confirm=1) or
        reports a key the previous read also reported (confirm=2). `finished`: the read must also
        end by t1, when the harness starts restoring the fabric (used for negative controls)."""
        hits, prev, last = [], set(), None
        for r in self.reads[period].get(leaf, []):
            if last is not None and r["cycle"] - 1 != last:  # a failed read breaks "consecutive"
                prev = set()
            last = r["cycle"]
            keys = {json.dumps(k) for k in r["mismatch"]}
            if t0 <= r["start"] <= t1 and r.get("t_data", r["start"]) <= t1 and (not finished or r["done"] <= t1):
                hits += [(r["done"], json.loads(k)) for k in (keys if confirm == 1 else keys & prev)]
            prev = keys
        return hits

    def hits(self, detector: str, trial: dict) -> list:
        """(time, key) pairs on the target leaf inside the trial window."""
        t0, t1, leaf = trial["t0"], trial["t_end"], trial["leaf"]
        kind, _, arg = detector.partition(":")
        if kind == "daemon":
            return [(a["t_mono"], a["key"]) for a in self.alerts[arg] if a["leaf"] == leaf and t0 <= a["t_mono"] <= t1]
        if kind in ("poll", "poll2"):
            return self.poll_hits(int(arg), leaf, t0, t1, 2 if kind == "poll2" else 1,
                                  finished=not trial.get("positive", True))
        out = []
        for r in self.route_check.get(leaf, []):
            if t0 <= r.get("start", -1) <= t1:
                out += [(r["done"], ["route", None, p]) for p in r.get("prefixes", [])]
        return out

    def detection(self, detector: str, trial: dict) -> float | None:
        affected = trial["affected"]
        if detector == "route_check":  # reports prefixes only, without the VRF
            wanted = {p[2] for p in affected if len(p) > 2 and p[0] == "route"} | {
                f"{p[1]}/32" for p in affected if len(p) > 1 and p[0] == "underlay"}
            found = [t for t, key in self.hits(detector, trial) if key[2] in wanted]
        else:
            found = [t for t, key in self.hits(detector, trial) if matches(key, affected)]
        return min(found) - trial["t0"] if found else None

    def false_alert(self, detector: str, trial: dict) -> bool:
        leaves = sorted({a["leaf"] for v in self.alerts for a in self.alerts[v]} | set(
            self.reads.get(1, {})) | set(self.route_check))
        kind = detector.partition(":")[0]
        if kind == "route_check":
            return any(r.get("rc", 0) != 0 and trial["t0"] <= r.get("start", -1) <= trial["t_end"]
                       for rs in self.route_check.values() for r in rs)
        return any(self.hits(detector, {**trial, "leaf": leaf}) for leaf in leaves)


def confirmed(t: dict) -> bool:
    ok = bool(t.get("confirmed")) and t.get("confirmed_at_end") is not False
    end = t.get("params", {}).get("asic_correct_at_end")  # B3: same criterion re-checked at window end
    if end is not None:
        ok = ok and (end != t["positive"])
    return ok


def affected_keys(t: dict) -> list:
    """For the next-hop-group fault, only the underlay routes left short of members."""
    counts = t.get("confirm", {}).get("nexthop_counts") if isinstance(t.get("confirm"), dict) else None
    if t["class"] == "sonic_sai_nhg" and t["positive"] and counts:
        n = 4 + int(t["leaf"].rsplit("sonic", 1)[1])
        others = [x for x in range(1, 9) if x != n]
        return [["underlay", f"10.255.0.{10 + x}"] for x, c in zip(others, counts) if c != 4]
    return t["affected"]


def negative_kind(run: Run, t: dict) -> str:
    """"event" if the negative action changed anything the daemon saw, else "noop"."""
    if not run.changes:
        return "noop" if t["class"] in NOOP_NEGATIVES else "event"
    i = bisect.bisect_left(run.changes, t["t0"])
    return "event" if i < len(run.changes) and run.changes[i] <= t["t_end"] else "noop"


def score_trials(run: Run) -> list:
    rows = []
    for t in jl(run.path / "trials.jsonl"):
        if "affected" in t:
            t = {**t, "affected": affected_keys(t)}
        row = {"class": t["class"], "positive": t["positive"], "leaf": t["leaf"], "seq": t["seq"],
               "neg_kind": "" if t["positive"] else negative_kind(run, t),
               "valid": t["valid"], "confirmed": confirmed(t), "exclusion": t.get("exclusion", ""),
               "load_before": t.get("load_before", "")}
        if t["valid"] and row["confirmed"]:
            for d in run.detectors():
                if d == "route_check" and t["positive"] and not t["leaf"].startswith("leaf-sonic"):
                    continue
                if t["positive"]:
                    lat = run.detection(d, t)
                    row[d] = "" if lat is None else round(lat, 4)
                else:
                    row[d] = int(run.false_alert(d, t))
        rows.append(row)
    return rows


def aggregate(rows: list, detectors: list) -> tuple:
    used = [r for r in rows if r["valid"] and r["confirmed"]]
    per_class, totals = [], []
    for cls in sorted({r["class"] for r in used}):
        for d in detectors:
            pos = [r for r in used if r["class"] == cls and r["positive"] and d in r]
            neg = [r for r in used if r["class"] == cls and not r["positive"] and d in r]
            lats = [r[d] for r in pos if r[d] != ""]
            per_class.append({"class": cls, "detector": d, "detected": len(lats), "positives": len(pos),
                              "median_s": round(statistics.median(lats), 6) if lats else "",
                              "max_s": round(max(lats), 6) if lats else "",
                              "false_alerts": sum(r[d] for r in neg), "negatives": len(neg)})
    for d in detectors:
        pos = [r for r in used if r["positive"] and d in r]
        k = sum(r[d] != "" for r in pos)
        lo, hi = wilson(k, len(pos))
        out = {"detector": d, "detected": k, "positives": len(pos), "lo": round(lo, 4), "hi": round(hi, 4)}
        for kind in ("event", "noop"):
            neg = [r for r in used if not r["positive"] and r["neg_kind"] == kind and d in r]
            fp = sum(r[d] for r in neg)
            out.update({f"fp_{kind}": fp, f"neg_{kind}": len(neg)})
        totals.append(out)
    return per_class, totals


def summarize_trials(results: Path, name: str, out: Path) -> dict:
    path = results / name
    if not (path / "trials.jsonl").exists():
        return {}
    run = Run(path)
    rows = score_trials(run)
    per_class, totals = aggregate(rows, run.detectors())
    write_csv(out / f"{name}_scored.csv", rows)
    write_csv(out / f"{name}_per_class.csv", per_class)
    write_csv(out / f"{name}_totals.csv", totals)
    loads = [r["load_before"] for r in rows if r["load_before"] != ""]
    return {"trials": len(rows), "used": sum(r["valid"] and r["confirmed"] for r in rows),
            "excluded": sum(not r["valid"] for r in rows),
            "unconfirmed": sum(r["valid"] and not r["confirmed"] for r in rows),
            "load_median": round(statistics.median(loads), 2) if loads else None,
            "load_max": round(max(loads), 2) if loads else None,
            "per_class": per_class, "totals": totals}


def summarize_churn(results: Path, out: Path, name: str = "churn") -> dict:
    path = results / name
    if not (path / "run_meta.json").exists():
        return {}
    meta = json.loads((path / "run_meta.json").read_text())
    start, stop = meta["t_start"], meta["t_end_check"]
    run = Run(path)
    events = jl(path / "events.jsonl")
    rows = []
    for v in run.alerts:
        al = [a for a in run.alerts[v] if start <= a["t_mono"] <= stop]
        kinds = defaultdict(int)
        for a in al:
            kinds[a["key"][0]] += 1
        rows.append({"detector": f"daemon:{v}", "episodes": len(al),
                     "keys": len({(a["leaf"], json.dumps(a["key"])) for a in al}),
                     "by_kind": json.dumps(dict(sorted(kinds.items())))})
    for p, leaves in run.reads.items():
        for need in (1, 2):
            episodes, kinds, keys = 0, defaultdict(int), set()
            for leaf, reads in leaves.items():
                streak, last = {}, None
                for r in reads:
                    if last is not None and r["cycle"] - 1 != last and need == 2:
                        streak = {}
                    last = r["cycle"]
                    now = {json.dumps(k) for k in r["mismatch"]}
                    streak = {k: streak.get(k, 0) + 1 for k in now}
                    if start <= r["start"] <= stop:
                        for k, n in streak.items():
                            if n == need:
                                episodes += 1
                                kinds[json.loads(k)[0]] += 1
                                keys.add((leaf, k))
            rows.append({"detector": f"poll{'2' if need == 2 else ''}:{p}", "episodes": episodes,
                         "keys": len(keys), "by_kind": json.dumps(dict(sorted(kinds.items())))})
    rc_bad = 0  # onsets of a reported prefix, like the pollers' episodes; unparsed failures count once
    for rs in run.route_check.values():
        prev: set = set()
        for r in rs:
            now = set(r.get("prefixes", [])) or ({"unparsed"} if r.get("rc", 0) != 0 or "error" in r else set())
            if start <= r.get("start", -1) <= stop:
                rc_bad += len(now - prev)
            prev = now
    rc_all = sum(1 for rs in run.route_check.values() for r in rs if start <= r.get("start", -1) <= stop)
    rows.append({"detector": "route_check", "episodes": rc_bad, "keys": "", "by_kind": f"runs {rc_all}"})
    write_csv(out / f"{name}.csv", rows)
    truth = {(leaf, json.dumps(k)) for leaf, keys in meta.get("end_snapshot", {}).items() for k in keys}
    checks = json.loads((path / "alert_checks.json").read_text()) if (path / "alert_checks.json").exists() else []
    leftover = {(c["leaf"], json.dumps(c["key"])) for c in checks
                if c["bgp_type2_lines"] == 0 and c["fdb_entries"]}
    real = []
    for row in rows:
        detector = row["detector"]
        if detector == "route_check":
            continue
        kind, _, arg = detector.partition(":")
        if kind == "daemon":
            keys = {(a["leaf"], json.dumps(a["key"])) for a in run.alerts[arg] if start <= a["t_mono"] <= stop}
        else:
            need = 2 if kind == "poll2" else 1
            keys = set()
            for leaf, reads in run.reads[int(arg)].items():
                prev, last = set(), None
                for r in reads:
                    if last is not None and r["cycle"] - 1 != last:
                        prev = set()
                    last = r["cycle"]
                    now = {json.dumps(k) for k in r["mismatch"]}
                    if start <= r["start"] <= stop:
                        keys |= {(leaf, k) for k in (now if need == 1 else now & prev)}
                    prev = now
        fdb = {x for x in keys if json.loads(x[1])[0] == "fdb"}
        row_truth = {"detector": detector, "keys": len(keys), "present_at_end": len(keys & truth),
                     "confirmed_leftover_fdb": len(keys & leftover),
                     "other_fdb": len(fdb - leftover), "non_fdb": len(keys - fdb),
                     "transient_only": len(keys - truth - leftover)}
        if kind == "daemon":
            cleared = alert_durations(path, arg)
            for label, group in (("other_fdb", fdb - leftover - truth), ("non_fdb", keys - fdb - truth)):
                v = [d for k in group for d in cleared.get(k, [])]
                row_truth[f"{label}_clear_median_s"] = round(statistics.median(v), 2) if v else ""
                row_truth[f"{label}_short"] = sum(1 for k in group if cleared.get(k) and max(cleared[k]) < 1.0)
        real.append(row_truth)
    write_csv(out / f"{name}_ground_truth.csv", real)
    actions = [e for e in events if e["type"] not in ("noop", "session_restore") and e.get("ok", True)]
    return {"rows": rows, "actions": len(actions), "failed": sum(not e.get("ok", True) for e in events),
            "restores": sum(e["type"] == "session_restore" for e in events),
            "duration_s": round(meta["t_stop"] - start, 1)}


def alert_durations(path: Path, variant: str) -> dict:
    """(leaf, key) -> seconds from each ALERT to its CLEAR (daemon alert logs)."""
    folder, name = ("daemon_full", "full") if variant == "fullread" else ("daemon", variant)
    out = defaultdict(list)
    for f in (path / folder).glob(f"*.{name}.alerts.jsonl"):
        raised = {}
        for a in jl(f):
            k = (a["leaf"], json.dumps(a["key"]))
            if a["kind"] == "ALERT":
                raised[k] = a["t_mono"]
            elif k in raised:
                out[k].append(a["t_mono"] - raised.pop(k))
    return out


def summarize_flap(results: Path, out: Path) -> dict:
    path = results / "flap"
    if not (path / "trials.jsonl").exists():
        return {}
    run = Run(path)
    cells = defaultdict(list)
    for t in jl(path / "trials.jsonl"):
        cells[(t["period_s"], t["positive"])].append(t)
    rows = []
    for (period, positive), group in sorted(cells.items()):
        used = [t for t in group if t["valid"] and t.get("confirmed")]
        row = {"period_s": period, "positive": positive, "n": len(used), "excluded": len(group) - len(used),
               "ref_installs_median": statistics.median([t["ref_installs"] for t in used]) if used else ""}
        for d in run.detectors():
            if positive:
                row[d] = sum(run.detection(d, t) is not None for t in used)
            else:
                row[d] = sum(run.false_alert(d, t) for t in used)
        rows.append(row)
    write_csv(out / "flap.csv", rows)
    return {"rows": rows}


def pct(values: list, q: float) -> float:
    v = sorted(values)
    k = (len(v) - 1) * q
    lo = int(k)
    hi = min(lo + 1, len(v) - 1)
    return v[lo] + (v[hi] - v[lo]) * (k - lo)


def summarize_convergence(results: Path, out: Path) -> dict:
    path = results / "convergence"
    samples = jl(path / "samples.jsonl")
    if not samples:
        return {}
    data = defaultdict(lambda: defaultdict(list))  # (fib, op, condition) -> block -> per-event medians
    for s in samples:
        groups = defaultdict(list)
        for leaf, lat in s["latency_ms"].items():
            groups["asic" if "sonic" in leaf else "kernel"].append(lat)
        for fib, lats in groups.items():
            data[(fib, s["op"], s["condition"])][s["block"]].append(statistics.median(lats))
    boots = {}
    for i, key in enumerate(sorted(data)):
        rng, blocks = random.Random(i), data[key]
        ids = list(blocks)
        boots[key] = [statistics.median([x for b in rng.choices(ids, k=len(ids)) for x in blocks[b]])
                      for _ in range(4000)]
    rows = []
    for key in sorted(data):
        fib, op, cond = key
        values = [x for v in data[key].values() for x in v]
        row = {"fib": fib, "op": op, "condition": cond, "blocks": len(data[key]), "events": len(values),
               "median_ms": round(statistics.median(values), 2), "p95_ms": round(pct(values, 0.95), 2)}
        off = (fib, op, "off")
        if cond != "off" and off in data:
            base = [x for v in data[off].values() for x in v]
            diff = sorted(a - b for a, b in zip(boots[key], boots[off]))
            row.update(diff_median_ms=round(row["median_ms"] - statistics.median(base), 2),
                       diff_ci_lo=round(diff[100], 2), diff_ci_hi=round(diff[-101], 2),
                       diff_median_pct=round(100 * (row["median_ms"] / statistics.median(base) - 1), 2),
                       diff_p95_pct=round(100 * (row["p95_ms"] / pct(base, 0.95) - 1), 2))
        rows.append(row)
    missing = defaultdict(int)
    for s in samples:
        missing[s["condition"]] += s.get("missing", 0)
    for row in rows:
        row["missing_observations"] = missing[row["condition"]]
    write_csv(out / "convergence.csv", rows)
    cpu = defaultdict(lambda: defaultdict(list))
    for r in jl(path / "resources.jsonl"):
        for k in ("detector_cpu_s", "bgpd_cpu_s", "redis_cpu_s"):
            if k in r:
                cpu[(r["phase"], r["condition"])][k.replace("_s", "_pct")].append(100 * r[k] / r["wall_s"])
        if "detector_rss_mib" in r:
            cpu[(r["phase"], r["condition"])]["rss_mib"].append(r["detector_rss_mib"])
        cpu[(r["phase"], r["condition"])]["load1"].append(r["load1"])
    over = [{"phase": ph, "condition": c, "blocks": len(m["load1"]),
             **{k: round(statistics.fmean(v), 1) for k, v in sorted(m.items())}}
            for (ph, c), m in sorted(cpu.items())]
    write_csv(out / "overhead.csv", over)
    return {"latency": rows, "overhead": over, "events": len(samples),
            "missing": sum(s.get("missing", 0) for s in samples)}


def summarize_scale(results: Path, out: Path) -> dict:
    path = results / "scale"
    runs = jl(path / "scale.jsonl")
    if not runs:
        return {}
    faults = jl(path / "scale_faults.jsonl")
    rows = []
    for size, cond in sorted({(r["size"], r["condition"]) for r in runs}):
        mine = [r for r in runs if r["size"] == size and r["condition"] == cond]
        row = {"size": size, "condition": cond, "reps": len(mine),
               "converged": all(r["converged"] for r in mine)}
        for phase in ("idle", "churn"):
            for k in ("detector_cpu_pct", "bgpd_cpu_pct", "redis_cpu_pct"):
                v = [r[phase][k] for r in mine if k in r[phase]]
                if v:  # the "off" baseline has no detector
                    row[f"{phase}_{k}"] = round(statistics.fmean(v), 1)
                    row[f"{phase}_{k}_range"] = f"{min(v)}-{max(v)}"
        v = [r["rss_mib"] for r in mine if "rss_mib" in r]
        if v:
            row["rss_mib"] = round(statistics.fmean(v), 1)
        reps = {r["rep"] for r in mine}
        ft = [f for f in faults if f["size"] == size and f["condition"] == cond and f["rep"] in reps]
        for fib in ("kernel", "asic") if cond != "off" else ():  # no fault trials without a detector
            pos = [f for f in ft if f["fib"] == fib and f["positive"] and f["clean"] and f["confirmed"]]
            neg = [f for f in ft if f["fib"] == fib and not f["positive"] and f["clean"] and f["confirmed"]]
            lats = [f["latency_s"] for f in pos if f["latency_s"] is not None]
            row.update({f"{fib}_detected": len(lats), f"{fib}_positives": len(pos),
                        f"{fib}_latency_median_s": round(statistics.median(lats), 3) if lats else "",
                        f"{fib}_latency_max_s": round(max(lats), 3) if lats else "",
                        f"{fib}_false": sum(bool(f["false_reports"]) for f in neg), f"{fib}_negatives": len(neg),
                        f"{fib}_excluded": sum(f["fib"] == fib and not (f["clean"] and f["confirmed"]) for f in ft)})
        for k in ("poll_read_ms_median", "poll_overruns", "eval_ms_max", "drift_keys"):
            v = [r[k] for r in mine if k in r]
            if v:
                row[k] = max(v) if k != "poll_read_ms_median" else round(statistics.median(v), 1)
        rows.append(row)
    write_csv(out / "scale.csv", rows)
    return {"rows": rows}


def summarize_boot(results: Path, out: Path) -> dict:
    cycles = jl(results / "boot_study" / "cycles.jsonl")
    if not cycles:
        return {}
    rows = []
    for c in cycles:
        log = results / "boot_study" / f"daemon_{c['cycle']:02d}.log"
        # A sidecar that crashed at startup stopped all of them in early runs: not a detection result.
        checker_ok = not (log.exists() and "Traceback" in log.read_text())
        for leaf, rec in c["leaves"].items():
            if "error" in rec:
                rows.append({"cycle": c["cycle"], "leaf": leaf, "error": rec["error"]})
                continue
            missing = [tuple(m) for m in rec["missing_from_appl"]]
            alerts = c["daemon"].get(leaf, {}).get("active", [])
            keys = {(k[1], k[2]) for k, _r in alerts if k[0] == "route"} | {
                ("default", f"{k[1]}/32") for k, _r in alerts if k[0] == "underlay"}
            rc = set(rec["route_check"].get("prefixes", []))
            rows.append({"cycle": c["cycle"], "leaf": leaf, "checker_ok": checker_ok,
                         "zebra_routes": rec["zebra_bgp_routes"],
                         "missing_appl": len(missing), "missing_asic": len(rec["missing_from_asic"]),
                         "daemon_alerted_missing": sum((v, p) in keys for v, p in missing),
                         "daemon_other_alerts": len(keys - set(missing)),
                         "route_check_rc": rec["route_check"].get("rc"),
                         "route_check_reported_missing": sum(p in rc for _v, p in missing),
                         "fpm_connection_lost": rec["fpm_connection_lost"]})
    write_csv(out / "boot_study.csv", rows)
    ok = [r for r in rows if "error" not in r]
    gaps = [r for r in ok if r["missing_appl"]]
    checked = [r for r in gaps if r["checker_ok"]]
    return {"cycles": len(cycles), "leaf_boots": len(ok), "errors": len(rows) - len(ok),
            "leaf_boots_without_bgp": sum(r["zebra_routes"] == 0 for r in ok),
            "cycles_checker_invalid": len({r["cycle"] for r in ok if not r["checker_ok"]}),
            "missing_routes_checked": sum(r["missing_appl"] for r in checked),
            "cycles_with_gap": len({r["cycle"] for r in gaps}), "leaf_boots_with_gap": len(gaps),
            "missing_routes": sum(r["missing_appl"] for r in gaps),
            "daemon_alerted_missing": sum(r["daemon_alerted_missing"] for r in checked),
            "route_check_reported_missing": sum(r["route_check_reported_missing"] for r in gaps),
            "daemon_other_alerts": sum(r["daemon_other_alerts"] for r in ok if r["checker_ok"]),
            "rows": rows}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", type=Path, default=Path("results/v6"))
    args = ap.parse_args()
    out = args.results / "summary"
    out.mkdir(parents=True, exist_ok=True)
    summary = {name: summarize_trials(args.results, name, out) for name in ("faults", "b3")}
    summary["churn"] = summarize_churn(args.results, out)
    # the run made before the confirm-read fix, kept for comparison
    summary["churn_prefix"] = summarize_churn(args.results, out, "churn_prefix")
    summary["flap"] = summarize_flap(args.results, out)
    summary["convergence"] = summarize_convergence(args.results, out)
    summary["scale"] = summarize_scale(args.results, out)
    summary["boot"] = summarize_boot(args.results, out)
    (out / "summary.json").write_text(json.dumps(summary, indent=1))
    print({k: v for k, v in summary["boot"].items() if k != "rows"})
    for r in summary["convergence"].get("overhead", []):
        print("overhead", r)
    for name in ("churn", "flap", "scale"):
        for r in summary[name].get("rows", []):
            print(name, r)
    for name in ("faults", "b3"):
        s = summary[name]
        if s:
            print(f"== {name}: {s['used']}/{s['trials']} used, load median {s['load_median']} max {s['load_max']}")
            for t in s["totals"]:
                print(f"  {t['detector']:20s} {t['detected']}/{t['positives']}  "
                      f"fp event {t['fp_event']}/{t['neg_event']}  noop {t['fp_noop']}/{t['neg_noop']}")


if __name__ == "__main__":
    main()
