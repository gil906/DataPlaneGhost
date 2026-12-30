#!/usr/bin/env python3
"""Regenerate every summary number and figure from the raw data in results/.

    python scripts/analyze.py [--results results]

Inputs (all produced by harnesses in benchmarks/v5 or scripts/):
  results/faults*/ trials.jsonl + daemon/*.{alerts,trace}.jsonl + poller.jsonl
  results/churn/, results/flap/, results/convergence/, results/scale/, results/b3/,
  results/bmp_reliability.json, results/stale_fdb_repro.json,
  results/nhg_leak_snapshot.json   (each only if present)
Outputs: results/summary/ (CSV, summary.json, summary.md, figures/*.png).
The only constants are the scoring rules below.

Scoring rules
 * A positive trial counts as detected if the detector raises an alert on the
   target leaf, on a key the harness changed, between the start of the injection
   command (t0) and the end of the observation window.  Latency is measured from
   t0, so it includes command execution and any protocol delay before the data
   plane actually diverges.
 * Any alert anywhere in a negative trial's window is a false alert.  Negatives
   are split into "event-driven" (BGP / SAI / stall classes: the control or data
   plane really changes) and "no-op" (tamper rewrites that leave the observed state
   identical or invisible, and the 10 ms self-healed deletion).  Only event-driven
   negatives can meaningfully produce false positives.
 * Trials whose fault/action was not independently confirmed (at injection, and
   at window end where recorded), or with an unhealthy baseline, are excluded from
   recall/false-positive rates and counted; every alert in the logs is
   nevertheless accounted for in the "alert accounting" table.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import random
import statistics
from collections import defaultdict
from pathlib import Path

VARIANTS = ("full", "no_history", "no_liveness")
DETECTORS = VARIANTS + ("poller",)
NOOP_NEGATIVES = {"frr_blackhole", "frr_nexthop_rewrite", "frr_fdb_rewrite", "frr_rmac_rewrite",
                  "frr_partial_ecmp", "frr_vrf_leak", "frr_selfheal_delete"}
CHURN_ACTIONS = ("advertise", "withdraw", "move", "mac_add", "mac_del", "mac_move", "session_flap")


def jl(path: Path) -> list:
    return [json.loads(l) for l in path.read_text().splitlines() if l.strip()] if path.exists() else []


def wilson(k: int, n: int, z: float = 1.96) -> str:
    if n == 0:
        return "-"
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return f"[{max(0.0, c - h):.3f}, {min(1.0, c + h):.3f}]"


def pct(values: list, q: float):
    if not values:
        return None
    s = sorted(values)
    pos = q * (len(s) - 1)
    lo, hi = int(math.floor(pos)), int(math.ceil(pos))
    return s[lo] + (s[hi] - s[lo]) * (pos - lo)


def med(values: list):
    return statistics.median(values) if values else None


def fmt(x, nd=2):
    return "-" if x is None else f"{x:.{nd}f}"


def count(items) -> dict:
    out = defaultdict(int)
    for i in items:
        out[i] += 1
    return dict(sorted(out.items()))


def write_csv(path: Path, rows: list) -> None:
    if not rows:
        return
    fields = list(dict.fromkeys(k for r in rows for k in r))
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def md(rows: list, cols: list | None = None) -> str:
    if not rows:
        return "(no rows)"
    cols = cols or list(dict.fromkeys(k for r in rows for k in r))
    out = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    out += ["| " + " | ".join(str(r.get(c, "")) for c in cols) + " |" for r in rows]
    return "\n".join(out)


# ---------------------------------------------------------------- raw logs
def daemon_alerts(run: Path, kind: str = "ALERT") -> dict:
    out = {v: [] for v in VARIANTS}
    for v in VARIANTS:
        for f in sorted((run / "daemon").glob(f"*.{v}.alerts.jsonl")):
            out[v] += [a for a in jl(f) if a["kind"] == kind]
    return out


def traces(run: Path) -> list:
    """(t, leaf, part, key, value) for every expected/observed change the daemons logged."""
    out = []
    for f in sorted((run / "daemon").glob("*.trace.jsonl")):
        leaf = f.name.split(".")[0]
        for rec in jl(f):
            for part in ("expected", "observed"):
                out += [(rec["t"], leaf, part, k, v) for k, v in rec[part]]
    out.sort(key=lambda r: r[0])
    return out


def between(rows: list, t0: float, t1: float) -> list:
    """Slice a time-sorted trace list."""
    lo, hi = 0, len(rows)
    while lo < hi:
        mid = (lo + hi) // 2
        if rows[mid][0] < t0:
            lo = mid + 1
        else:
            hi = mid
    out = []
    while lo < len(rows) and rows[lo][0] <= t1:
        out.append(rows[lo])
        lo += 1
    return out


def poller_hits(cycles: list) -> list:
    """One record per key and poll; `run` = number of consecutive polls reporting it, `onset` = first."""
    hits, prev = [], {}
    for c in cycles:
        for leaf, rec in c["leaves"].items():
            if "error" in rec:
                continue
            keys = {json.dumps(k) for k in rec.get("mismatch", [])}
            before = prev.get(leaf, {})
            now = {k: before.get(k, 0) + 1 for k in keys}
            hits += [{"leaf": leaf, "key": json.loads(k), "t_start": rec["start"], "t_mono": rec["done"],
                      "onset": now[k] == 1, "run": now[k]} for k in sorted(keys)]
            prev[leaf] = now
    return hits


def all_alerts(run: Path) -> dict:
    alerts = daemon_alerts(run)
    alerts["poller"] = poller_hits(jl(run / "poller.jsonl"))
    return alerts


def alert_time(detector: str, a: dict) -> float:
    return a["t_start"] if detector == "poller" else a["t_mono"]


def window(detector: str, alerts: dict, t0: float, end: float) -> list:
    return [a for a in alerts[detector] if t0 <= alert_time(detector, a) <= end]


def matches(key: list, patterns: list) -> bool:
    return any(key[:len(p)] == p for p in patterns)


def confirmed(t: dict) -> bool:
    ok = bool(t.get("confirmed"))
    if t.get("confirmed_at_end") is False:
        ok = False
    end = t.get("params", {}).get("asic_correct_at_end")  # B3: same criterion re-checked at window end
    if end is not None:
        ok = ok and (end != t["positive"])
    return ok


def two_poll_false_alerts(cycles: list, trials: list) -> tuple:
    """Negative windows in which a key mismatched in one poll inside the window and again in the next."""
    hits = poller_hits(cycles)
    second = [h for h in hits if h["run"] == 2]
    first = {(h["leaf"], json.dumps(h["key"]), h["t_start"]) for h in hits if h["run"] == 1}
    starts = defaultdict(list)
    for c in cycles:
        for leaf, rec in c["leaves"].items():
            starts[leaf].append(rec["start"])
    firsts_of_confirmed = []
    for h in second:
        earlier = [s for s in starts[h["leaf"]] if s < h["t_start"]]
        if earlier and (h["leaf"], json.dumps(h["key"]), max(earlier)) in first:
            firsts_of_confirmed.append(max(earlier))
    bad = sum(any(t["t0"] <= s <= t["t_end"] for s in firsts_of_confirmed) for t in trials)
    return bad, len(trials)


# ---------------------------------------------------------------- fault trials
def score_faults(runs: list) -> tuple:
    scored, accounting, two_poll = [], [], []
    for run in runs:
        alerts = all_alerts(run)
        trace = traces(run)
        trials = jl(run / "trials.jsonl")
        for t in trials:
            row = {"run": run.name, "class": t["class"], "category": t["category"], "positive": t["positive"],
                   "neg_kind": "" if t["positive"] else ("no-op" if t["class"] in NOOP_NEGATIVES else "event-driven"),
                   "seq": t["seq"], "leaf": t["leaf"], "valid": t["valid"], "confirmed": confirmed(t),
                   "exclusion": t.get("exclusion", ""), "heal_error": t.get("heal_error", "")}
            if t["valid"]:
                row["inject_cmd_s"] = round(t["t_injected"] - t["t0"], 4)
                changes = between(trace, t["t0"], t["t_end"])
                row["traced_changes_in_window"] = len(changes) if trace else ""
                for d in DETECTORS:
                    win = window(d, alerts, t["t0"], t["t_end"])
                    mine = [a for a in win if a["leaf"] == t["leaf"] and matches(a["key"], t["affected"])]
                    other = [a for a in win if a not in mine]
                    if t["positive"]:
                        row[f"{d}_detected"] = bool(mine)
                        row[f"{d}_latency_s"] = round(min(a["t_mono"] for a in mine) - t["t0"], 4) if mine else ""
                        row[f"{d}_other_alerts"] = len(other)
                    else:
                        row[f"{d}_false_alerts"] = len(win)
                    if other:
                        row[f"{d}_other_keys"] = json.dumps([[a["leaf"], a["key"]] for a in other][:8])
            scored.append(row)
        negatives = [t for t in trials if t["valid"] and not t["positive"] and confirmed(t)]
        cycles = jl(run / "poller.jsonl")
        for label, group in (("event-driven", [t for t in negatives if t["class"] not in NOOP_NEGATIVES]),
                             ("no-op", [t for t in negatives if t["class"] in NOOP_NEGATIVES])):
            if group:
                k, n = two_poll_false_alerts(cycles, group)
                two_poll.append({"run": run.name, "negatives": label, "trials_with_alert": f"{k}/{n}",
                                 "wilson95": wilson(k, n)})
        for d in DETECTORS:
            phases = defaultdict(int)
            for a in alerts[d]:
                if d == "poller" and not a["onset"]:
                    continue
                ta = alert_time(d, a)
                hit = [t for t in trials if "t0" in t and t["t0"] <= ta <= t.get("t_end", t["t0"])]
                if not hit:
                    phase = "outside trial windows (prepare, jitter, heal)"
                else:
                    t = hit[0]
                    mine = a["leaf"] == t["leaf"] and matches(a["key"], t["affected"])
                    if not t["valid"] or not confirmed(t):
                        phase = "window of an excluded/unconfirmed trial"
                    elif not t["positive"]:
                        phase = "negative-trial window (false alert)"
                    elif mine:
                        phase = "positive window, injected key (detection)"
                    else:
                        phase = "positive window, other key"
                phases[phase] += 1
            for phase, n in sorted(phases.items()):
                accounting.append({"run": run.name, "detector": d, "where": phase, "alert_onsets": n})
    return scored, accounting, two_poll


def latency_row(label: str, detector: str, lats: list, inject: list) -> dict:
    return {"class": label, "detector": detector, "n": len(lats), "min_s": fmt(min(lats) if lats else None, 3),
            "median_s": fmt(med(lats), 3), "p95_s": fmt(pct(lats, 0.95), 3),
            "max_s": fmt(max(lats) if lats else None, 3), "inject_cmd_median_s": fmt(med(inject), 3)}


def summarize_faults(scored: list) -> dict:
    ok = [r for r in scored if r["valid"] and r["confirmed"]]
    pos, neg = [r for r in ok if r["positive"]], [r for r in ok if not r["positive"]]
    event_neg = [r for r in neg if r["neg_kind"] == "event-driven"]
    noop_neg = [r for r in neg if r["neg_kind"] == "no-op"]
    by_class = defaultdict(list)
    for r in scored:
        by_class[r["class"]].append(r)
    per_class, latency = [], []
    for cls, rows in sorted(by_class.items()):
        p = [r for r in pos if r["class"] == cls]
        n = [r for r in neg if r["class"] == cls]
        rec = {"class": cls, "category": rows[0]["category"], "trials": len(rows),
               "excluded": sum(not r["valid"] for r in rows),
               "unconfirmed_pos": sum(r["valid"] and not r["confirmed"] and r["positive"] for r in rows),
               "unconfirmed_neg": sum(r["valid"] and not r["confirmed"] and not r["positive"] for r in rows),
               "negative_kind": "no-op" if cls in NOOP_NEGATIVES else "event-driven"}
        for d in DETECTORS:
            rec[f"{d}_detected"] = f"{sum(r[f'{d}_detected'] for r in p)}/{len(p)}" if p else "-"
        for d in DETECTORS:
            rec[f"{d}_neg_with_alert"] = f"{sum(r[f'{d}_false_alerts'] > 0 for r in n)}/{len(n)}" if n else "-"
        per_class.append(rec)
        for d in DETECTORS:
            hit = [r for r in p if r[f"{d}_detected"]]
            if p:
                latency.append(latency_row(cls, d, [r[f"{d}_latency_s"] for r in hit],
                                           [r["inject_cmd_s"] for r in hit]))
    totals = []
    for d in DETECTORS:
        k = sum(r[f"{d}_detected"] for r in pos)
        lats = [r[f"{d}_latency_s"] for r in pos if r[f"{d}_detected"]]
        row = {"detector": d, "detected": f"{k}/{len(pos)}", "recall_wilson95": wilson(k, len(pos)),
               "pooled_from_command_median_s": fmt(med(lats), 3), "pooled_p95_s": fmt(pct(lats, 0.95), 3),
               "pooled_max_s": fmt(max(lats) if lats else None, 3)}
        for label, group in (("event_neg", event_neg), ("noop_neg", noop_neg), ("all_neg", neg)):
            fk = sum(r[f"{d}_false_alerts"] > 0 for r in group)
            row[f"{label}_with_alert"] = f"{fk}/{len(group)}"
            row[f"{label}_wilson95"] = wilson(fk, len(group))
        row["other_key_alerts_in_pos_windows"] = sum(r[f"{d}_other_alerts"] for r in pos)
        totals.append(row)
    checks = []
    for label, group in (("positive", pos), ("event-driven negative", event_neg), ("no-op negative", noop_neg)):
        traced = [r for r in group if r.get("traced_changes_in_window", "") != ""]
        if traced:
            checks.append({"trial_kind": label, "trials_with_traces": len(traced),
                           "with_any_expected_or_observed_change": sum(r["traced_changes_in_window"] > 0 for r in traced)})
    counts = {"trials": len(scored), "positive_scored": len(pos), "negative_scored": len(neg),
              "excluded": sum(not r["valid"] for r in scored),
              "unconfirmed": sum(r["valid"] and not r["confirmed"] for r in scored),
              "exclusion_reasons": count(r["exclusion"] for r in scored if not r["valid"]),
              "heal_errors": sum(bool(r["heal_error"]) for r in scored)}
    return {"totals": totals, "per_class": per_class, "latency": latency, "trace_checks": checks, "counts": counts}


def nhg_stuck_routes(run: Path) -> list:
    """For positive SAI next-hop-group trials: how many VTEP routes ended with fewer than 4 next hops."""
    pos = [t for t in jl(run / "trials.jsonl")
           if t["class"] == "sonic_sai_nhg" and t["positive"] and t["valid"] and t.get("confirmed")]
    shapes = count(json.dumps(sorted(c for c in t["confirm"]["nexthop_counts"] if c != 4)) for t in pos)
    return [{"next_hop_counts_of_non_full_vtep_routes": k, "trials": v, "of": len(pos)} for k, v in shapes.items()]


# ---------------------------------------------------------------- churn
def verified_events(events: list, trace: list, horizon: float = 10.0) -> list:
    """Which attempted churn actions visibly changed the daemons' expected state within `horizon` s."""
    expected = [r for r in trace if r[2] == "expected"]
    rows = []
    for kind in CHURN_ACTIONS + ("session_restore",):
        done = [e for e in events if e["type"] == kind and e.get("ok", True)]
        seen = 0
        for e in done:
            win = between(expected, e["t"], e["t"] + horizon)
            if "prefix" in e:
                seen += any(k[0] == "route" and k[2] == e["prefix"] for _t, _l, _p, k, _v in win)
            elif "mac" in e:
                seen += any(k[0] == "fdb" and k[2] == e["mac"] for _t, _l, _p, k, _v in win)
            else:
                name = f"leaf-frr{e['leaf']}" if e["leaf"] <= 4 else f"leaf-sonic{e['leaf'] - 4}"
                seen += any(k[0] == "underlay" and leaf == name for _t, leaf, _p, k, _v in win)
        if done:
            rows.append({"event": kind, "attempted": len(done), "with_expected_state_change": seen})
    return rows


def summarize_churn(run: Path) -> dict:
    events = jl(run / "events.jsonl")
    meta = json.loads((run / "run_meta.json").read_text())
    start, stop, end = meta["t_start"], meta["t_stop"], meta["t_end_check"]
    alerts, clears = daemon_alerts(run), daemon_alerts(run, "CLEAR")
    cycles = [c for c in jl(run / "poller.jsonl") if start <= c["start"] <= end]
    leaf_polls = sum(len(c["leaves"]) for c in cycles)
    rows = []
    for v in VARIANTS:
        al = [a for a in alerts[v] if start <= a["t_mono"] <= end]
        durations, stuck = [], 0
        for a in al:
            later = [c["t_mono"] for c in clears[v]
                     if c["leaf"] == a["leaf"] and c["key"] == a["key"] and c["t_mono"] > a["t_mono"]]
            durations += [min(later) - a["t_mono"]] if later else []
            stuck += not later
        rows.append({"detector": v, "alert_episodes": len(al),
                     "distinct_leaf_keys": len({(a["leaf"], json.dumps(a["key"])) for a in al}),
                     "cleared_after_median_s": fmt(med(durations)),
                     "cleared_after_max_s": fmt(max(durations) if durations else None), "never_cleared": stuck,
                     "episodes_by_kind_reason": json.dumps(count(f"{a['key'][0]}:{a['reason']}" for a in al))})
    hits = poller_hits(cycles)
    for name, need in (("poller (10 s snapshot)", 1), ("poller, 2 consecutive polls", 2)):
        episodes = [h for h in hits if h["run"] == need]
        rows.append({"detector": name, "alert_episodes": len(episodes),
                     "distinct_leaf_keys": len({(h["leaf"], json.dumps(h["key"])) for h in episodes}),
                     "leaf_polls_with_alert": f"{len({(h['leaf'], h['t_start']) for h in hits if h['run'] >= need})}/{leaf_polls}",
                     "episodes_by_kind_reason": json.dumps(count(h["key"][0] for h in episodes))})
    actions = [e for e in events if e["type"] in CHURN_ACTIONS and e.get("ok", True)]
    return {"rows": rows, "actions_attempted": len(actions),
            "actions_failed": sum(not e.get("ok", True) for e in events),
            "noop_draws": sum(e["type"] == "noop" for e in events),
            "verification": verified_events(events, traces(run)),
            "duration_s": round(stop - start, 1), "final_state_check": meta.get("final_check"),
            "initial_state_check": meta.get("initial_dirty")}


def classify_residue(path: Path) -> list:
    """Would the bridge actually use the leftover entry for an untagged frame? (kernel's own lookup)."""
    rows = []
    for c in json.loads(path.read_text()):
        get = c["bridge_get"]
        if "not found" in get:
            use = "not used (no untagged entry; frame is flooded)"
        elif "dev vxlan" in get:
            use = "USED (frames sent to the old VTEP)"
        elif " dev eth" in f" {get}":
            use = "not used (local port entry wins)"
        else:
            use = f"other: {get}"
        rows.append({"use": use, "bgp_advertised": c["bgp_type2_lines"] > 0, "cleared": c["cleared_before_check"]})
    grouped = count((r["use"], r["bgp_advertised"], r["cleared"]) for r in rows)
    return [{"bridge_lookup": k[0], "bgp_still_advertises_mac": k[1], "cleared_before_check": k[2],
             "alerted_keys": v} for k, v in grouped.items()]


def summarize_repro(path: Path) -> list:
    runs = json.loads(path.read_text())["runs"]
    rows = []
    for scenario in ("move_local", "remote_only"):
        g = [r for r in runs if r["scenario"] == scenario]
        row = {"scenario": scenario, "reps": len(g), "leftover_vxlan_entry_after_removal": sum(r["residue"] for r in g),
               "mac_learned_as_remote_first": sum(any("dst " in l for l in r["steps"]["remote_learned"]["fdb"]) for r in g),
               "vxlan_delete_event_seen": sum(any(l.startswith("Deleted") and "dev vxlan" in l for l in r["monitor"])
                                              for r in g)}
        if scenario == "move_local":
            row["vxlan_self_entry_still_present_while_local"] = sum(
                any("dev vxlan" in l and "dst " in l for l in r["steps"]["now_local"]["fdb"]) for r in g)
        rows.append(row)
    return rows


def summarize_traffic(path: Path) -> list:
    data = json.loads(path.read_text())
    rows = []
    for scenario in ("move_local", "move_local_aged", "remote_only"):
        g = [r for r in data["runs"] if r["scenario"] == scenario]
        row = {"scenario": scenario, "reps": len(g),
               "reps_with_leftover_entry": sum(any("dev vxlan" in l for l in r["before"]["fdb"]) for r in g),
               "reps_silent_to_bgp": sum(r["before"]["bgp_type2_lines"] == 0 for r in g)}
        for phase in ("as_left", "after_delete"):
            row[f"{phase}_delivered"] = f"{sum(r[phase]['delivered'] for r in g)}/{sum(r[phase]['sent'] for r in g)}"
            row[f"{phase}_outer_vteps"] = "/".join(map(str, sorted({len(r[phase]["outer_vteps"]) for r in g})))
        rows.append(row)
    return rows


def summarize_recovery(path: Path) -> list:
    runs = json.loads(path.read_text())["runs"]
    return [{"reps": len(runs),
             **{f"{p}_delivered": f"{sum(r[p]['delivered'] for r in runs)}/{sum(r[p]['sent'] for r in runs)}"
                for p in ("silent", "after_speaking")}}]


def summarize_cleanups(res: Path) -> list:
    rows = []
    for f in sorted([*res.glob("*/cleanup*.json"), *res.glob("stale_fdb_cleanup*.json")]):
        c = json.loads(f.read_text())
        rows.append({"file": str(f.relative_to(res)), "leftover_keys_deleted": len(c["deleted"]),
                     "clean_afterwards": c["clean"]})
    return rows


def summarize_nhg_leak(path: Path) -> list:
    return [{"leaf": leaf, "crm_nexthop_group_used": v["crm_nexthop_group_used"],
             "asic_next_hop_groups": v["asic_next_hop_groups"],
             "groups_referenced_by_no_route": len(v["asic_groups_referenced_by_no_route"]),
             "their_member_counts": json.dumps(count(g["members"] for g in v["asic_groups_referenced_by_no_route"]))}
            for leaf, v in json.loads(path.read_text())["leaves"].items()]


# ---------------------------------------------------------------- flap
def summarize_flap(run: Path) -> dict:
    trials = jl(run / "trials.jsonl")
    alerts = all_alerts(run)
    cells = defaultdict(list)
    for t in trials:
        cells[(t["period_s"], t["positive"])].append(t)
    rows = []
    for (period, positive), group in sorted(cells.items()):
        ts = [t for t in group if t["valid"] and t.get("confirmed")]
        row = {"period_s": period,
               "condition": "SAI route failure (detections)" if positive else "healthy (trials with any alert)",
               "n": len(ts), "excluded_or_unconfirmed": len(group) - len(ts),
               "ref_installs_median": med([t["ref_installs"] for t in ts])}
        for d in DETECTORS:
            hit = 0
            for t in ts:
                win = window(d, alerts, t["t0"], t["t_end"])
                hit += any(a["leaf"] == t["leaf"] and matches(a["key"], t["affected"]) for a in win) \
                    if positive else bool(win)
            row[d] = f"{hit}/{len(ts)}"
        rows.append(row)
    return {"rows": rows}


# ---------------------------------------------------------------- convergence / overhead
def block_values(samples: list) -> dict:
    """(fib, op, daemon) -> {block: [per-event median latency over observer leaves]}."""
    out = defaultdict(lambda: defaultdict(list))
    for s in samples:
        groups = defaultdict(list)
        for leaf, lat in s["latency_ms"].items():
            groups["asic" if "sonic" in leaf else "kernel"].append(lat)
        for fib, lats in groups.items():
            out[(fib, s["op"], s["daemon"])][s["block"]].append(statistics.median(lats))
    return out


def block_boot(blocks: dict, rng: random.Random, iters: int = 4000) -> list:
    """Bootstrap distribution of the median, resampling whole blocks (the randomised unit)."""
    ids = list(blocks)
    return [statistics.median([x for b in rng.choices(ids, k=len(ids)) for x in blocks[b]]) for _ in range(iters)]


def interval(dist: list) -> str:
    s = sorted(dist)
    return f"[{s[int(0.025 * len(s))]:.1f}, {s[int(0.975 * len(s)) - 1]:.1f}]"


def summarize_convergence(run: Path) -> dict:
    samples = jl(run / "samples.jsonl")
    data = block_values(samples)
    rows, boots = [], {}
    for i, key in enumerate(sorted(data)):
        fib, op, on = key
        values = [x for v in data[key].values() for x in v]
        boots[key] = block_boot(data[key], random.Random(i))
        rows.append({"fib": fib, "op": op, "daemon": "on" if on else "off", "blocks": len(data[key]),
                     "events": len(values), "median_ms": fmt(statistics.median(values), 1),
                     "median_ci95_block_bootstrap": interval(boots[key]), "p95_ms": fmt(pct(values, 0.95), 1),
                     "mean_ms": fmt(statistics.fmean(values), 1)})
    diffs = []
    for fib in ("kernel", "asic"):
        for op in ("advertise", "withdraw"):
            on, off = (fib, op, True), (fib, op, False)
            if on not in data or off not in data:
                continue
            a = statistics.median([x for v in data[on].values() for x in v])
            b = statistics.median([x for v in data[off].values() for x in v])
            diffs.append({"fib": fib, "op": op, "median_on_minus_off_ms": fmt(a - b, 1),
                          "ci95_ms_block_bootstrap": interval([x - y for x, y in zip(boots[on], boots[off])]),
                          "relative": f"{100 * (a - b) / b:+.1f}%" if b else "-"})
    lats = [l for s in samples for l in s["latency_ms"].values()]
    return {"latency": rows, "difference": diffs, "events": len(samples),
            "observations": len(lats), "negative_latencies": sum(l < 0 for l in lats),
            "observations_missing": sum(s.get("missing", 0) for s in samples),
            "command_to_origin_median_ms": fmt(med([s["command_to_origin_ms"] for s in samples
                                                    if "command_to_origin_ms" in s]), 1)}


def summarize_overhead(run: Path) -> list:
    groups = defaultdict(list)
    for r in jl(run / "resources.jsonl"):
        groups[(r["phase"], r["daemon"])].append(r)
    out = []
    for (phase, on), rs in sorted(groups.items()):
        wall = sum(r["wall_s"] for r in rs)
        row = {"phase": phase, "daemon": "on" if on else "off", "intervals": len(rs), "seconds": round(wall, 1),
               "bgpd_cpu_pct_1core_8leaves": fmt(100 * sum(r["bgpd_cpu_s"] for r in rs) / wall, 1)}
        if on:
            row["daemon_cpu_pct_1core_8sidecars"] = fmt(100 * sum(r["daemon_cpu_s"] for r in rs) / wall, 1)
            row["daemon_rss_mib_sum_mean"] = fmt(statistics.fmean(r["daemon_rss_mib"] for r in rs), 1)
            row["daemon_rss_mib_sum_max"] = fmt(max(r["daemon_rss_mib"] for r in rs), 1)
        out.append(row)
    return out


def summarize_bmp(path: Path) -> list:
    rows = []
    for r in json.loads(path.read_text())["runs"]:
        d = r["delivered"]
        rows.append({"monitors": "+".join(r["monitors"]),
                     "initial_dump_evpn_nlri": json.dumps(r["initial_dump_evpn_nlri"]),
                     "initial_dump_ipv4_nlri": r["initial_dump_ipv4_nlri"], "cycles": r["cycles"],
                     "capture_alive_at_end": r.get("capture_alive"), "parse_errors": r.get("parse_errors"),
                     **{k: f"{v}/{r['cycles']}" for k, v in d.items()}})
    return rows


# ---------------------------------------------------------------- figures
def figures(out: Path, scored: list, conv_run: Path) -> list:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    made = []
    (out / "figures").mkdir(exist_ok=True)
    pos = [r for r in scored if r["positive"] and r["valid"] and r["confirmed"]]
    if pos:
        fig, ax = plt.subplots(figsize=(6, 3.6))
        for d, label in (("full", "daemon (full)"), ("no_history", "daemon, no history window"),
                         ("poller", "10 s snapshot, same comparator")):
            lat = sorted(r[f"{d}_latency_s"] for r in pos if r[f"{d}_detected"])
            if lat:
                ax.step(lat, [(i + 1) / len(pos) for i in range(len(lat))], where="post", label=label)
        ax.set_xlabel("time from fault-injection command to first alert (s)")
        ax.set_ylabel(f"fraction of {len(pos)} positive trials")
        ax.set_ylim(0, 1.02)
        ax.grid(alpha=0.3)
        ax.legend(fontsize=8)
        fig.tight_layout()
        fig.savefig(out / "figures" / "detection_latency_cdf.png", dpi=200)
        made.append("figures/detection_latency_cdf.png")
    samples = jl(conv_run / "samples.jsonl")
    if samples:
        fig, axes = plt.subplots(1, 2, figsize=(7, 3.2))
        for ax, fib in zip(axes, ("kernel", "asic")):
            data, labels = [], []
            for op in ("advertise", "withdraw"):
                for on in (False, True):
                    data.append([l for s in samples if s["op"] == op and s["daemon"] == on
                                 for leaf, l in s["latency_ms"].items() if ("sonic" in leaf) == (fib == "asic")])
                    labels.append(f"{op[:5]}\n{'on' if on else 'off'}")
            ax.boxplot(data, showfliers=False)
            ax.set_xticks(range(1, len(labels) + 1))
            ax.set_xticklabels(labels, fontsize=8)
            ax.set_title("Linux FIB (FRR leaves)" if fib == "kernel" else "ASIC_DB (SONiC-vs leaves)", fontsize=9)
            ax.set_ylabel("ms after origin FIB change")
        fig.tight_layout()
        fig.savefig(out / "figures" / "convergence.png", dpi=200)
        made.append("figures/convergence.png")
    return made


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", type=Path, default=Path(__file__).resolve().parent.parent / "results")
    args = ap.parse_args()
    res, out = args.results, args.results / "summary"
    out.mkdir(parents=True, exist_ok=True)
    text = ["# Generated summary (scripts/analyze.py)", ""]
    summary = {}

    def section(name: str, rows: list, csv_name: str, note: str = "") -> None:
        write_csv(out / csv_name, rows)
        text.extend([f"## {name}", md(rows), ""] + ([note, ""] if note else []))

    def fault_sections(prefix: str, title: str, runs: list) -> list:
        scored, accounting, two_poll = score_faults(runs)
        if not scored:
            return []
        write_csv(out / f"{prefix}_scored.csv", scored)
        f = summary[prefix] = summarize_faults(scored)
        f["alert_accounting"], f["poller_two_consecutive_false_alerts"] = accounting, two_poll
        section(f"{title}: totals", f["totals"], f"{prefix}_totals.csv", f"counts: `{json.dumps(f['counts'])}`")
        section(f"{title}: per class", f["per_class"], f"{prefix}_per_class.csv")
        section(f"{title}: latency from injection command, per class", f["latency"], f"{prefix}_latency.csv")
        section(f"{title}: poller requiring 2 consecutive polls, false alerts only", two_poll,
                f"{prefix}_poller_2x_false_alerts.csv",
                "Detection by this rule is not measurable: windows are shorter than two poll periods.")
        section(f"{title}: did the trial window contain any traced state change?", f["trace_checks"],
                f"{prefix}_trace_checks.csv")
        section(f"{title}: every alert in the logs, by where it occurred", accounting, f"{prefix}_alert_accounting.csv")
        return scored

    faults = sorted(p for p in res.glob("faults*") if (p / "trials.jsonl").exists())
    scored = fault_sections("faults", "Faults", faults)
    for run in faults:
        stuck = nhg_stuck_routes(run)
        if stuck:
            summary["nhg_stuck_routes"] = stuck
            section("SAI next-hop-group member failure: shape of the resulting divergence", stuck, "nhg_stuck.csv")
    fault_sections("b3", "B3 runtime replay", [res / "b3"] if (res / "b3" / "trials.jsonl").exists() else [])
    if (res / "nhg_leak_snapshot.json").exists():
        summary["nhg_leak"] = summarize_nhg_leak(res / "nhg_leak_snapshot.json")
        section("SONiC next-hop groups left behind (snapshot after the fault run)", summary["nhg_leak"], "nhg_leak.csv")
    if (res / "churn" / "run_meta.json").exists():
        c = summary["churn"] = summarize_churn(res / "churn")
        section("Churn (no injected faults)", c["rows"], "churn.csv",
                "`" + json.dumps({k: v for k, v in c.items() if k not in ("rows", "verification")}) + "`")
        section("Churn: attempted actions that visibly changed expected state", c["verification"],
                "churn_verification.csv")
    if (res / "churn" / "alert_checks.json").exists():
        summary["churn_residue"] = classify_residue(res / "churn" / "alert_checks.json")
        section("Churn: alerted FRR FDB keys, checked in the kernel", summary["churn_residue"], "churn_residue.csv")
    if (res / "stale_fdb_repro.json").exists():
        summary["stale_fdb_repro"] = summarize_repro(res / "stale_fdb_repro.json")
        section("Leftover VXLAN FDB entry: controlled reproduction (leaf-frr4)", summary["stale_fdb_repro"],
                "stale_fdb_repro.csv")
    if (res / "stale_fdb_traffic.json").exists():
        summary["stale_fdb_traffic"] = summarize_traffic(res / "stale_fdb_traffic.json")
        section("Leftover VXLAN FDB entry: delivery of unicast frames to a silent host", summary["stale_fdb_traffic"],
                "stale_fdb_traffic.csv")
    if (res / "stale_fdb_recovery.json").exists():
        summary["stale_fdb_recovery"] = summarize_recovery(res / "stale_fdb_recovery.json")
        section("Leftover VXLAN FDB entry: delivery before and after the silent host sends one ARP request",
                summary["stale_fdb_recovery"], "stale_fdb_recovery.csv")
    cleanups = summarize_cleanups(res)
    if cleanups:
        summary["cleanups"] = cleanups
        section("Lab cleanups between experiments", cleanups, "cleanups.csv")
    if (res / "flap" / "trials.jsonl").exists():
        fl = summary["flap"] = summarize_flap(res / "flap")
        section("Flap", fl["rows"], "flap.csv")
    conv = res / "convergence"
    if (conv / "samples.jsonl").exists():
        cv = summary["convergence"] = summarize_convergence(conv)
        section("Convergence (per-event median over observer leaves)", cv["latency"], "convergence_latency.csv")
        section("Convergence: daemon on minus off", cv["difference"], "convergence_difference.csv",
                "`" + json.dumps({k: v for k, v in cv.items() if k not in ("latency", "difference")}) + "`")
    if (conv / "resources.jsonl").exists():
        summary["overhead"] = summarize_overhead(conv)
        section("Overhead", summary["overhead"], "overhead.csv")
    if (res / "scale" / "scale.jsonl").exists():
        summary["scale"] = jl(res / "scale" / "scale.jsonl")
        section("Scale", summary["scale"], "scale.csv")
    if (res / "bmp_reliability.json").exists():
        summary["bmp"] = summarize_bmp(res / "bmp_reliability.json")
        section("FRR 10.7.1 BMP EVPN delivery", summary["bmp"], "bmp_reliability.csv")

    made = figures(out, scored, conv)
    text += ["## Figures", *[f"- {m}" for m in made]]
    (out / "summary.json").write_text(json.dumps(summary, indent=1))
    (out / "summary.md").write_text("\n".join(text) + "\n")
    print(f"wrote {out}/summary.md ({len(scored)} fault trials, figures: {made})")


if __name__ == "__main__":
    main()
