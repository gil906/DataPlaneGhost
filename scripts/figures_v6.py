#!/usr/bin/env python3
"""Paper figures from the analyzer's CSV files.

    python scripts/figures_v6.py --results results/v6 --out results/v6/summary/figures
"""
from __future__ import annotations

import argparse
import csv
from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

plt.rcParams.update({"font.size": 7, "font.family": "serif", "pdf.fonttype": 42, "ps.fonttype": 42})

DETECTORS = [("daemon:full", "DPG", "C0", "-", "o"), ("daemon:fast", "DPG fast", "C0", "--", "s"),
             ("daemon:no_history", "DPG no-history", "C5", "-.", "P"),
             ("daemon:fullread-full", "Full-read", "C4", ":", "v"),
             ("poller:P1/single", "poll 1 s", "C1", "-", "^"), ("poller:P1/confirm2", "poll 1 s ×2", "C1", "--", "^"),
             ("poller:P2/single", "poll 2 s", "C2", "-", "D"), ("poller:P2/confirm2", "poll 2 s ×2", "C2", "--", "D"),
             ("poller:P10/single", "poll 10 s", "C3", "-", "x")]


def rows(path: Path) -> list:
    with path.open() as f:
        return list(csv.DictReader(f))


def transient(results: Path, out: Path) -> None:
    summary = rows(results / "transient" / "summary" / "summary.csv")
    true = {(r["class"], r["d_s"]): float(r["true_s_median"])
            for r in rows(results / "transient" / "summary" / "durations.csv") if r["role"] == "positive"}
    ticks = [0.2, 0.4, 0.7, 1, 1.5, 2, 3, 5]
    fig, axes = plt.subplots(2, 1, figsize=(3.45, 3.5), sharex=True)
    for ax, (cat, title, classes) in zip(axes, (
            ("tamper", "tamper faults", ("frr_blackhole", "frr_fdb_rewrite", "frr_nexthop_rewrite")),
            ("fib_stall", "stall faults", ("frr_zebra_stall", "sonic_orch_stall")))):
        for det, label, colour, style, marker in DETECTORS:
            pts = []
            for r in summary:
                if r["role"] == "positive" and r["class"] == cat and r["detector"] == det and int(r["trials"]):
                    x = sum(true[(c, r["d_s"])] for c in classes) / len(classes)
                    pts.append((x, float(r["rate"])))
            if not pts:
                continue
            pts.sort()
            ax.plot(*zip(*pts), style, color=colour, marker=marker, ms=3, lw=1, label=label)
        ax.set_xscale("log")
        ax.set_xticks(ticks)
        ax.set_xticklabels([f"{t:g}" for t in ticks])
        ax.minorticks_off()
        ax.set_title(title, fontsize=7)
        ax.set_ylabel("Fraction detected")
        ax.set_ylim(-0.03, 1.03)
        ax.grid(alpha=0.3, lw=0.5)
    axes[1].set_xlabel("Fault duration (s)")
    fig.legend(*axes[0].get_legend_handles_labels(), fontsize=5.5, frameon=False, ncol=3, loc="lower center")
    fig.tight_layout(pad=0.3, rect=(0, 0.11, 1, 1))
    fig.savefig(out / "transient.pdf", bbox_inches="tight", pad_inches=0.02)
    plt.close(fig)


def scale(results: Path, out: Path) -> None:
    data = defaultdict(dict)
    for r in rows(results / "summary" / "scale.csv"):
        data[r["condition"]][int(r["size"])] = r
    order = [("incremental", "DPG", "C0", "o"), ("full", "Full-read", "C4", "v"),
             ("poll1", "poll 1 s", "C1", "^"), ("poll2", "poll 2 s", "C2", "D"), ("poll10", "poll 10 s", "C3", "x"),
             ("off", "no detector", "0.6", ".")]
    fig, axes = plt.subplots(1, 2, figsize=(3.45, 1.9), sharey=True)
    for ax, phase in zip(axes, ("idle", "churn")):
        for cond, label, colour, marker in order:
            sizes = sorted(data.get(cond, {}))
            if not sizes:
                continue
            y = [sum(float(data[cond][s][f"{phase}_{k}_cpu_pct"] or 0) for k in ("detector", "bgpd")) / 100
                 for s in sizes]
            ax.plot([s / 1000 for s in sizes], y, color=colour, marker=marker, ms=3, lw=1, label=label)
        ax.set_title("idle" if phase == "idle" else "route churn", fontsize=7)
        ax.set_xlabel("Extra prefixes (thousands)")
        ax.grid(alpha=0.3, lw=0.5)
    axes[0].set_ylabel("Cores, detector + bgpd")
    axes[0].set_yscale("log")
    fig.legend(*axes[0].get_legend_handles_labels(), loc="lower center", ncol=3, fontsize=5.5, frameon=False)
    fig.tight_layout(pad=0.3, rect=(0, 0.13, 1, 1))
    fig.savefig(out / "scale_cpu.pdf")
    plt.close(fig)


def faults(results: Path, out: Path) -> None:
    scored = [r for r in rows(results / "summary" / "faults_scored.csv")
              if r["positive"] == "True" and r["valid"] == "True" and r["confirmed"] == "True"]
    order = [("daemon:full", "DPG", "C0", "-"), ("daemon:no_history", "DPG no-history", "C0", "--"),
             ("daemon:fullread", "Full-read", "C4", ":"), ("poll:1", "poll 1 s", "C1", "-"),
             ("poll2:1", "poll 1 s ×2", "C1", "--"), ("poll:2", "poll 2 s", "C2", "-"),
             ("poll2:2", "poll 2 s ×2", "C2", "--"), ("poll:10", "poll 10 s", "C3", "-"),
             ("poll2:10", "poll 10 s ×2", "C3", "--")]
    fig, ax = plt.subplots(figsize=(3.45, 2.6))
    for det, label, colour, style in order:
        have = [r for r in scored if det in r]
        lats = sorted(float(r[det]) for r in have if r[det] != "")
        if not lats:
            continue
        ax.step([lats[0]] + lats, [0] + [(i + 1) / len(have) for i in range(len(lats))],
                where="post", color=colour, ls=style, lw=1, label=label)
    ax.set_xscale("log")
    ax.set_xlim(left=0.1)
    ax.set_xlabel("Time from injection command (s)")
    ax.set_ylabel("Fraction of faults detected")
    ax.set_ylim(-0.02, 1.02)
    ax.grid(alpha=0.3, lw=0.5)
    fig.legend(*ax.get_legend_handles_labels(), fontsize=5.5, frameon=False, ncol=3, loc="lower center")
    fig.tight_layout(pad=0.3, rect=(0, 0.15, 1, 1))
    fig.savefig(out / "latency_cdf.pdf", bbox_inches="tight", pad_inches=0.02)
    plt.close(fig)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", type=Path, default=Path("results/v6"))
    ap.add_argument("--out", type=Path)
    args = ap.parse_args()
    out = args.out or args.results / "summary" / "figures"
    out.mkdir(parents=True, exist_ok=True)
    for name, fn in (("transient", transient), ("scale", scale), ("faults", faults)):
        try:
            fn(args.results, out)
            print("wrote", name)
        except FileNotFoundError as exc:
            print("skipped", name, exc)


if __name__ == "__main__":
    main()
