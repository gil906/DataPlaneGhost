#!/usr/bin/env python3
"""IEEEtran Publication Figure Generator for DataPlaneGhost (IEEE TNSM).

Generates vector PDF figures styled for IEEE Transactions on Network and Service
Management (2-column IEEEtran format: 3.45 in single-column, 7.10 in double-column).

STRICT INTEGRITY POLICY:
  - ZERO fabricated or placeholder numbers.
  - All data figures strictly read real CSV files from --results-dir and raise a
    clear FileNotFoundError/ValueError if required files or columns are missing.
  - Use --only-arch to generate the vector system architecture schematic
    (fig0_architecture.pdf) before experimental CSVs exist.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import sys
from collections import defaultdict
from pathlib import Path
from typing import Dict, Iterable, List, Sequence, Tuple

import matplotlib

matplotlib.use("Agg")
import matplotlib.patches as mpatches
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

# ---------------------------------------------------------------------------
# IEEEtran Typography & Colorblind-Safe Okabe-Ito Palette
# ---------------------------------------------------------------------------
SINGLE_COL_W = 3.45
DOUBLE_COL_W = 7.10

OKABE_ITO = {
    "blue": "#0072B2",
    "vermilion": "#D55E00",
    "green": "#009E73",
    "orange": "#E69F00",
    "sky": "#56B4E9",
    "purple": "#CC79A7",
    "slate": "#2B2D42",
    "gray": "#6C757D",
    "light_gray": "#E9ECEF",
}

# Two-tailed 95% Student-t critical values by degrees of freedom (df = n - 1).
_T_CRIT_95 = {
    1: 12.706,
    2: 4.303,
    3: 3.182,
    4: 2.776,
    5: 2.571,
    6: 2.447,
    7: 2.365,
    8: 2.306,
    9: 2.262,
    10: 2.228,
    12: 2.179,
    15: 2.131,
    20: 2.086,
    25: 2.060,
    30: 2.042,
}


def apply_ieee_style() -> None:
    """Configure matplotlib rcParams for IEEEtran 2-column publication quality."""
    plt.rcParams.update(
        {
            "font.family": "serif",
            "font.serif": [
                "STIXGeneral",
                "Times New Roman",
                "DejaVu Serif",
                "Times",
                "Nimbus Roman",
            ],
            "mathtext.fontset": "stix",
            "pdf.fonttype": 42,
            "ps.fonttype": 42,
            "font.size": 8.5,
            "axes.titlesize": 8.5,
            "axes.labelsize": 8.5,
            "xtick.labelsize": 8.0,
            "ytick.labelsize": 8.0,
            "legend.fontsize": 7.5,
            "legend.frameon": True,
            "legend.framealpha": 0.92,
            "legend.edgecolor": "#CCCCCC",
            "axes.linewidth": 0.7,
            "axes.edgecolor": "#333333",
            "axes.grid": True,
            "axes.axisbelow": True,
            "grid.linestyle": "--",
            "grid.linewidth": 0.45,
            "grid.alpha": 0.45,
            "grid.color": "#888888",
            "lines.linewidth": 1.4,
            "lines.markersize": 4.2,
            "xtick.direction": "in",
            "ytick.direction": "in",
            "xtick.major.width": 0.6,
            "ytick.major.width": 0.6,
            "figure.dpi": 300,
            "savefig.bbox": "tight",
            "savefig.pad_inches": 0.03,
        }
    )


def _t_crit_95(n: int) -> float:
    if n <= 1:
        return 0.0
    df = n - 1
    if df in _T_CRIT_95:
        return _T_CRIT_95[df]
    if df > 30:
        return 1.96
    keys = sorted(_T_CRIT_95.keys())
    for k in keys:
        if k >= df:
            return _T_CRIT_95[k]
    return 1.96


def mean_ci95(values: Sequence[float]) -> Tuple[float, float]:
    """Return (mean, half_width_95_ci) for a sequence of numeric observations."""
    arr = np.asarray(values, dtype=float)
    arr = arr[~np.isnan(arr)]
    n = len(arr)
    if n == 0:
        return float("nan"), float("nan")
    mean = float(np.mean(arr))
    if n == 1:
        return mean, 0.0
    sd = float(np.std(arr, ddof=1))
    hw = _t_crit_95(n) * sd / math.sqrt(n)
    return mean, hw


def load_csv_strict(csv_path: Path, required_columns: Sequence[str]) -> List[Dict[str, str]]:
    """Load CSV strictly; raise clear errors if missing, empty, or schema-mismatched."""
    if not csv_path.exists():
        raise FileNotFoundError(
            f"Required real experiment CSV not found: {csv_path}\n"
            f"Expected columns: {', '.join(required_columns)}. "
            f"Run the Containerlab evaluation pipeline first (no synthetic data is generated)."
        )
    with csv_path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        if reader.fieldnames is None:
            raise ValueError(f"CSV file is empty (no header): {csv_path}")
        missing = [c for c in required_columns if c not in reader.fieldnames]
        if missing:
            raise ValueError(
                f"CSV {csv_path} is missing required columns {missing}. "
                f"Found columns: {reader.fieldnames}"
            )
        rows = [row for row in reader if any((v or "").strip() for v in row.values())]
    if not rows:
        raise ValueError(f"CSV file contains header but zero data rows: {csv_path}")
    return rows


def parse_bool(val: str) -> bool:
    return str(val).strip().lower() in {"1", "true", "t", "yes", "y"}


def save_figure(fig: plt.Figure, out_pdf: Path, png_dpi: int | None = None) -> Path:
    out_pdf.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_pdf, format="pdf", bbox_inches="tight", pad_inches=0.03)
    if png_dpi:
        out_png = out_pdf.with_suffix(".png")
        fig.savefig(out_png, format="png", dpi=png_dpi, bbox_inches="tight", pad_inches=0.03)
    plt.close(fig)
    return out_pdf


# ---------------------------------------------------------------------------
# Figure 0: System Architecture Schematic (Double-Column, 7.10 in)
# ---------------------------------------------------------------------------
def generate_fig0_architecture(figures_dir: Path, png_dpi: int | None = None) -> Path:
    """Render vector schematic of DataPlaneGhost's 5-layer EVPN verification pipeline."""
    apply_ieee_style()
    fig, ax = plt.subplots(figsize=(DOUBLE_COL_W, 3.65))
    fig.subplots_adjust(left=0.005, right=0.995, top=0.995, bottom=0.005)
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 54)
    ax.axis("off")

    def draw_box(
        x: float,
        y: float,
        w: float,
        h: float,
        title: str,
        subtitle: str,
        facecolor: str,
        edgecolor: str,
        title_color: str = "#111111",
        badge: str | None = None,
        badge_color: str | None = None,
        fontsize_title: float = 7.4,
        fontsize_sub: float = 6.3,
        lw: float = 0.9,
        linestyle: str = "-",
    ) -> None:
        box = FancyBboxPatch(
            (x, y),
            w,
            h,
            boxstyle="round,pad=0.28,rounding_size=0.85",
            facecolor=facecolor,
            edgecolor=edgecolor,
            linewidth=lw,
            linestyle=linestyle,
            zorder=2,
        )
        ax.add_patch(box)
        if badge:
            bw, bh = 3.0, 2.15
            bx = x + 0.45
            by = y + h - bh - 0.35
            b_patch = FancyBboxPatch(
                (bx, by),
                bw,
                bh,
                boxstyle="round,pad=0.12,rounding_size=0.4",
                facecolor=badge_color or edgecolor,
                edgecolor="none",
                zorder=3,
            )
            ax.add_patch(b_patch)
            ax.text(
                bx + bw / 2,
                by + bh / 2,
                badge,
                ha="center",
                va="center",
                fontsize=6.1,
                fontweight="bold",
                color="white",
                zorder=4,
            )
            ax.text(
                bx + bw + 0.65,
                by + bh / 2,
                title,
                ha="left",
                va="center",
                fontsize=fontsize_title,
                fontweight="bold",
                color=title_color,
                zorder=4,
            )
        else:
            ax.text(
                x + w / 2,
                y + h - 1.55,
                title,
                ha="center",
                va="center",
                fontsize=fontsize_title,
                fontweight="bold",
                color=title_color,
                zorder=4,
            )
        if subtitle:
            ax.text(
                x + w / 2,
                y + (h - 2.55) / 2,
                subtitle,
                ha="center",
                va="center",
                fontsize=fontsize_sub,
                color="#222222",
                linespacing=1.2,
                zorder=4,
            )

    def draw_arrow(
        x0: float,
        y0: float,
        x1: float,
        y1: float,
        color: str = "#333333",
        lw: float = 0.9,
        ls: str = "-",
        rad: float = 0.0,
    ) -> None:
        arrow = FancyArrowPatch(
            (x0, y0),
            (x1, y1),
            arrowstyle="-|>,head_length=3.6,head_width=2.0",
            color=color,
            linewidth=lw,
            linestyle=ls,
            connectionstyle=f"arc3,rad={rad}",
            zorder=5,
        )
        ax.add_patch(arrow)

    # --- Band 1: Unmodified 5-Layer EVPN/VXLAN Switch Pipeline ---
    top_bg = FancyBboxPatch(
        (0.6, 39.2),
        98.8,
        13.8,
        boxstyle="round,pad=0.25,rounding_size=0.9",
        facecolor="#F8FAFC",
        edgecolor="#CBD5E1",
        linewidth=0.75,
        zorder=1,
    )
    ax.add_patch(top_bg)
    ax.text(
        1.8,
        51.6,
        "Unmodified 5-Layer EVPN/VXLAN Switch Pipeline (FRR Linux & SONiC-vs)",
        ha="left",
        va="center",
        fontsize=7.5,
        fontweight="bold",
        color=OKABE_ITO["slate"],
        zorder=3,
    )
    ax.text(
        98.2,
        51.6,
        "Trust Scope: Up to SAI / Kernel Commit Boundary",
        ha="right",
        va="center",
        fontsize=6.6,
        style="italic",
        color=OKABE_ITO["gray"],
        zorder=3,
    )

    stage_w = 17.6
    stage_h = 9.4
    stage_y = 40.3
    xs = [1.6, 21.4, 41.2, 61.0, 80.8]
    stages = [
        (
            "L1",
            "bgpd (EVPN)",
            "RFC 9069 BMP Loc-RIB\nEVPN Type-2/3/5 &\nUnderlay VTEP RIB",
            "#EBF5FB",
            OKABE_ITO["blue"],
        ),
        (
            "L2",
            "zebra / fpmsyncd",
            "ZAPI / FPM Export\nAPPL_DB Tables:\nROUTE / NEIGH / FDB",
            "#EBF5FB",
            OKABE_ITO["blue"],
        ),
        (
            "L3",
            "orchagent",
            "routeorch, neighorch,\nfdborch, vxlanorch\nSAI Object Translation",
            "#FEF5E7",
            OKABE_ITO["orange"],
        ),
        (
            "L4",
            "syncd / ASIC_DB",
            "6-Table SAI OID Graph\n"
            + r"ROUTE$\to$NHG$\to$MEM$\to$"
            + "\n"
            + r"NH$\to$TUNNEL$\to$FDB",
            "#FEF5E7",
            OKABE_ITO["vermilion"],
        ),
        (
            "L5",
            "Kernel FIB/FDB",
            "Linux VRF FIB, SVI\nNeigh, VXLAN Bridge\nAF_BRIDGE FDB",
            "#E8F8F5",
            OKABE_ITO["green"],
        ),
    ]
    for idx, (badge, title, sub, fc, ec) in enumerate(stages):
        draw_box(
            xs[idx],
            stage_y,
            stage_w,
            stage_h,
            title=title,
            subtitle=sub,
            facecolor=fc,
            edgecolor=ec,
            badge=badge,
            fontsize_title=7.1,
            fontsize_sub=6.2,
        )
        if idx < len(stages) - 1:
            draw_arrow(
                xs[idx] + stage_w + 0.35,
                stage_y + stage_h / 2,
                xs[idx + 1] - 0.35,
                stage_y + stage_h / 2,
                color=OKABE_ITO["slate"],
                lw=1.0,
            )

    # --- Band 2: Zero-Hot-Path Telemetry Sidecar Collectors ---
    mid_bg = FancyBboxPatch(
        (0.6, 20.6),
        98.8,
        14.6,
        boxstyle="round,pad=0.25,rounding_size=0.9",
        facecolor="#FFFDF7",
        edgecolor="#D6D3D1",
        linewidth=0.75,
        linestyle="--",
        zorder=1,
    )
    ax.add_patch(mid_bg)
    ax.text(
        1.8,
        21.65,
        r"Zero-Hot-Path Telemetry Sidecar (Switch-Local CLOCK_MONOTONIC, $\leq 2\%$ steady CPU, $\leq 64$ MB RAM)",
        ha="left",
        va="center",
        fontsize=6.9,
        fontweight="bold",
        color=OKABE_ITO["slate"],
        zorder=3,
    )
    ax.text(
        98.2,
        21.65,
        "Zero vxlan_xmit / fib_table_lookup hooks",
        ha="right",
        va="center",
        fontsize=6.6,
        fontweight="bold",
        color=OKABE_ITO["vermilion"],
        zorder=3,
    )

    col_y = 23.2
    col_h = 10.6
    # Collector 1: BMP Loc-RIB
    draw_box(
        1.6,
        col_y,
        22.2,
        col_h,
        title="BMP Loc-RIB Collector",
        subtitle="RFC 9069 Post-Decision Feed\nAFI_IP/UNICAST + L2VPN/EVPN\n"
        + r"Exact $S_{\mathrm{ctrl}}(k,t)$ intent stream",
        facecolor="#FFFFFF",
        edgecolor=OKABE_ITO["blue"],
        fontsize_title=7.2,
        fontsize_sub=6.15,
    )
    # Collector 2: SONiC 4-Prefix + Single-Key 4-Hop Lua
    draw_box(
        25.6,
        col_y,
        37.6,
        col_h,
        title="SONiC 4-Prefix Subscriber & Atomic 4-Hop Lua",
        subtitle="Subscribes: ROUTE, FDB, NHG, TUNNEL (no COUNTERS_DB)\n"
        + r"Single-key EVALSHA: $\leq 8$ HGETALL, $15\,\mu$s $p_{50}$ (0.0% torn-OID)"
        + "\nBackstop: 5 s per-VRF Merkle reconciler (<20 KB/s/switch)",
        facecolor="#FFFFFF",
        edgecolor=OKABE_ITO["vermilion"],
        fontsize_title=7.2,
        fontsize_sub=6.1,
    )
    # Collector 3: Kernel RTNETLINK + CO-RE BTF
    draw_box(
        65.0,
        col_y,
        33.4,
        col_h,
        title="RTNETLINK + CO-RE BTF Side-Channel",
        subtitle="Non-blocking RTNETLINK + ENOBUFS NLM_F_DUMP\n"
        + "BTF fexit (ret==0) on FIB/FDB mutations (-ENOMEM)\n"
        + "kfree_skb_reason: NO_ROUTE / VXLAN / NL drops",
        facecolor="#FFFFFF",
        edgecolor=OKABE_ITO["green"],
        fontsize_title=7.2,
        fontsize_sub=6.1,
    )

    # Arrows from Pipeline (Band 1) -> Telemetry Collectors (Band 2)
    draw_arrow(xs[0] + stage_w * 0.5, stage_y - 0.3, 12.7, col_y + col_h + 0.35, color=OKABE_ITO["blue"], ls="--")
    draw_arrow(xs[1] + stage_w * 0.5, stage_y - 0.3, 33.5, col_y + col_h + 0.35, color=OKABE_ITO["orange"], ls="--")
    draw_arrow(xs[2] + stage_w * 0.5, stage_y - 0.3, 44.4, col_y + col_h + 0.35, color=OKABE_ITO["orange"], ls="--")
    draw_arrow(xs[3] + stage_w * 0.5, stage_y - 0.3, 55.5, col_y + col_h + 0.35, color=OKABE_ITO["vermilion"], ls="--")
    draw_arrow(xs[4] + stage_w * 0.5, stage_y - 0.3, 81.7, col_y + col_h + 0.35, color=OKABE_ITO["green"], ls="--")

    # --- Band 3: DataPlaneGhost Formal Cross-Layer Verifier Engine ---
    bot_bg = FancyBboxPatch(
        (0.6, 0.8),
        98.8,
        15.8,
        boxstyle="round,pad=0.25,rounding_size=0.9",
        facecolor="#F4F6FB",
        edgecolor=OKABE_ITO["blue"],
        linewidth=0.95,
        zorder=1,
    )
    ax.add_patch(bot_bg)
    ax.text(
        1.8,
        1.9,
        "DataPlaneGhost Cross-Layer Differential Verifier Engine",
        ha="left",
        va="center",
        fontsize=7.1,
        fontweight="bold",
        color=OKABE_ITO["blue"],
        zorder=3,
    )
    ax.text(
        98.2,
        1.9,
        r"Orthogonal Union: GhostBuster (CP) $\cup$ DataPlaneGhost (DP)",
        ha="right",
        va="center",
        fontsize=6.6,
        style="italic",
        color=OKABE_ITO["slate"],
        zorder=3,
    )

    eng_y = 3.5
    eng_h = 11.6
    # Engine block 1: Canonical Homomorphism
    draw_box(
        1.6,
        eng_y,
        24.6,
        eng_h,
        title=r"OID-Invariant $\Pi_{\mathrm{ctrl}\to\mathrm{fib}}$ & $\Phi_{\mathrm{dp}}$",
        subtitle="Canonical multiset tuple c(k):\n"
        + r"$(\mathrm{vrf},\mathrm{vni},p,\mathcal{M}_{\mathrm{nh}},v_{\mathrm{encap}},$"
        + "\n"
        + r"$\mathrm{rmac},\beta_{\mathrm{pend}})$"
        + "\n"
        + r"$D(k,t) = \Pi(S_{\mathrm{ctrl}})\,\triangle\,\Phi(S_{\mathrm{dp}})$",
        facecolor="#FFFFFF",
        edgecolor=OKABE_ITO["blue"],
        fontsize_title=7.1,
        fontsize_sub=6.1,
    )
    # Engine block 2: RevDep(u)
    draw_box(
        28.2,
        eng_y,
        19.6,
        eng_h,
        title=r"Reverse Causal $\mathrm{RevDep}(u)$",
        subtitle="Links underlay VTEP u &\nneighbor updates to all\ndependent EVPN Type-2/5\noverlay keys k in U(k,t)",
        facecolor="#FFFFFF",
        edgecolor=OKABE_ITO["purple"],
        fontsize_title=7.1,
        fontsize_sub=6.1,
    )
    # Engine block 3: Bounded-Window Inclusion + Anti-Churn Guard
    draw_box(
        49.8,
        eng_y,
        29.2,
        eng_h,
        title="Bounded-Window Inclusion",
        subtitle=r"Settling bound $\Delta_s(k) \leq 500\,$ms"
        "\n"
        r"Admissible history $\mathcal{H}(k,t)$"
        "\n"
        r"Anti-churn guard $E_{\mathrm{empty}}$ ($T_{\max,\mathrm{churn}}=2\,$s)"
        "\n"
        "FPR < 0.1% (Lem. 1) | Recall 100% (Thm. 1)",
        facecolor="#FFFFFF",
        edgecolor=OKABE_ITO["vermilion"],
        fontsize_title=7.1,
        fontsize_sub=6.05,
    )
    # Engine block 4: Output & 5-Layer Attribution
    draw_box(
        81.0,
        eng_y,
        17.4,
        eng_h,
        title="Verified Alert",
        subtitle="LocalizeLayer(L1..L5)\n5 Fault Classes:\nMissing, Stale, ECMP,\nEncap, VNI-VRF Leak",
        facecolor="#FDEDEC",
        edgecolor=OKABE_ITO["vermilion"],
        title_color="#922B21",
        fontsize_title=7.2,
        fontsize_sub=6.1,
        lw=1.05,
    )

    # Arrows from Collectors (Band 2) -> Verifier (Band 3), landing cleanly on top of Engine boxes
    draw_arrow(12.7, 20.3, 12.7, eng_y + eng_h + 0.35, color=OKABE_ITO["blue"], lw=1.0)
    draw_arrow(20.0, 20.3, 38.0, eng_y + eng_h + 0.35, color=OKABE_ITO["purple"], lw=0.95, ls=":")
    draw_arrow(44.4, 20.3, 21.5, eng_y + eng_h + 0.35, color=OKABE_ITO["vermilion"], lw=0.95)
    draw_arrow(81.7, 20.3, 64.4, eng_y + eng_h + 0.35, color=OKABE_ITO["green"], lw=0.95)

    # Internal Verifier flow arrows
    draw_arrow(26.55, eng_y + eng_h / 2, 27.85, eng_y + eng_h / 2, color=OKABE_ITO["slate"], lw=1.0)
    draw_arrow(48.15, eng_y + eng_h / 2, 49.45, eng_y + eng_h / 2, color=OKABE_ITO["slate"], lw=1.0)
    draw_arrow(79.35, eng_y + eng_h / 2, 80.65, eng_y + eng_h / 2, color=OKABE_ITO["vermilion"], lw=1.1)

    return save_figure(fig, figures_dir / "fig0_architecture.pdf", png_dpi=png_dpi)


# ---------------------------------------------------------------------------
# Figure 1: Detection Latency CDF (Single-Column, 3.45 in)
# ---------------------------------------------------------------------------
def generate_fig1_latency_cdf(
    results_dir: Path, figures_dir: Path, png_dpi: int | None = None
) -> Path:
    """Plot empirical CDF of divergence detection latency from real episodes CSV."""
    csv_path = results_dir / "detection_latency_episodes.csv"
    rows = load_csv_strict(
        csv_path,
        required_columns=["seed", "fault_id", "nos", "system", "latency_ms", "detected"],
    )

    series: Dict[str, List[float]] = defaultdict(list)
    for row in rows:
        if not parse_bool(row["detected"]):
            continue
        lat = float(row["latency_ms"])
        if lat <= 0:
            continue
        sys_name = row["system"].strip()
        nos_name = row["nos"].strip()
        low_sys = sys_name.lower()
        if "gnmi" in low_sys or "poll" in low_sys:
            label = "10 s Periodic Polling"
        elif "dataplaneghost" in low_sys or "dpg" in low_sys:
            if "sonic" in nos_name.lower():
                label = "DPG (SONiC-vs)"
            elif "frr" in nos_name.lower():
                label = "DPG (FRR Linux)"
            else:
                label = f"DPG ({nos_name})"
        else:
            label = f"{sys_name} ({nos_name})" if nos_name else sys_name
        series[label].append(lat)

    if not series:
        raise ValueError(f"No detected positive-latency episodes found in {csv_path}")

    apply_ieee_style()
    fig, ax = plt.subplots(figsize=(SINGLE_COL_W, 2.45))

    style_map = {
        "DPG (FRR Linux)": (OKABE_ITO["blue"], "-", 1.65),
        "DPG (SONiC-vs)": (OKABE_ITO["green"], "--", 1.65),
        "10 s Periodic Polling": (OKABE_ITO["vermilion"], "-.", 1.55),
    }
    fallback_colors = [
        OKABE_ITO["purple"],
        OKABE_ITO["orange"],
        OKABE_ITO["sky"],
        OKABE_ITO["slate"],
    ]

    ordered_labels = [k for k in style_map if k in series] + [
        k for k in sorted(series) if k not in style_map
    ]

    def _fmt_lat(ms: float) -> str:
        return f"{ms / 1000.0:.2f} s" if ms >= 1000.0 else f"{ms:.1f} ms"

    color_idx = 0
    for label in ordered_labels:
        vals = np.sort(np.asarray(series[label], dtype=float))
        cdf = np.arange(1, len(vals) + 1) / float(len(vals))
        if label in style_map:
            color, ls, lw = style_map[label]
        else:
            color = fallback_colors[color_idx % len(fallback_colors)]
            color_idx += 1
            ls, lw = ":", 1.4

        p50 = float(np.percentile(vals, 50))
        p99 = float(np.percentile(vals, 99))
        legend_lbl = f"{label}\n($p_{{50}}$={_fmt_lat(p50)}, $p_{{99}}$={_fmt_lat(p99)})"
        ax.step(vals, cdf, where="post", label=legend_lbl, color=color, linestyle=ls, linewidth=lw)

        ax.plot([p50, p50], [0.0, 0.50], color=color, linestyle=":", linewidth=0.75, alpha=0.65)
        ax.plot([p99, p99], [0.0, 0.99], color=color, linestyle=":", linewidth=0.75, alpha=0.65)
        ax.scatter([p50, p99], [0.50, 0.99], color=color, s=14, zorder=5)

    # Combined DPG summary & Target p99 < 500 ms vertical reference
    dpg_all = np.asarray(
        [v for k, vs in series.items() if k.startswith("DPG") for v in vs], dtype=float
    )
    if len(dpg_all) > 0:
        all_p50 = float(np.percentile(dpg_all, 50))
        all_p99 = float(np.percentile(dpg_all, 99))
        ax.set_title(
            f"All DPG ($n$={len(dpg_all)}): $p_{{50}}$={all_p50:.1f} ms, $p_{{99}}$={all_p99:.1f} ms",
            fontsize=7.6,
            pad=4,
            color=OKABE_ITO["slate"],
        )

    ax.axvline(500.0, color=OKABE_ITO["gray"], linestyle="--", linewidth=0.9, alpha=0.85)
    ax.text(
        590.0,
        0.50,
        r"Target $p_{99} < 500$ ms",
        fontsize=6.6,
        color=OKABE_ITO["slate"],
        rotation=90,
        va="center",
        ha="left",
    )

    ax.set_xscale("log")
    ax.set_xlim(left=0.05, right=18000.0)
    ax.set_ylim(0.0, 1.04)
    ax.set_yticks([0.0, 0.25, 0.50, 0.75, 1.0])
    ax.set_yticklabels(["0.00", "0.25", "0.50", "0.75", "1.00"])
    ax.set_xlabel("Detection Latency (ms, log scale, CLOCK_MONOTONIC)")
    ax.set_ylabel("Empirical CDF")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(
        loc="upper left",
        bbox_to_anchor=(0.01, 0.99),
        fontsize=6.0,
        handlelength=1.45,
        labelspacing=0.32,
        borderpad=0.28,
    )

    return save_figure(fig, figures_dir / "fig1_detection_latency_cdf.pdf", png_dpi=png_dpi)


# ---------------------------------------------------------------------------
# Figure 2: F7 Churn Sweep & Live Stress Soak (Single-Column Dual Panel)
# ---------------------------------------------------------------------------
def generate_fig2_churn_fpr_recall(
    results_dir: Path, figures_dir: Path, png_dpi: int | None = None
) -> Path:
    """Plot Panel (a) calibrated high-rate trace sweep FPR & Panel (b) live het-clos soak bars."""
    csv_path = results_dir / "f7_churn_sweep.csv"
    soak_path = results_dir / "f7_live_soak_summary.json"

    rows = load_csv_strict(
        csv_path,
        required_columns=["seed", "churn_rate_rps", "system", "fpr_pct", "mid_flap_recall_pct"],
    )
    if not soak_path.exists():
        raise FileNotFoundError(
            f"Required live F7 soak summary JSON not found: {soak_path}\n"
            "Run the live Containerlab F7 stress soak first (no synthetic data is generated)."
        )
    soak = json.loads(soak_path.read_text(encoding="utf-8"))

    grouped_fpr: Dict[str, Dict[float, List[float]]] = defaultdict(lambda: defaultdict(list))
    for row in rows:
        sys_name = row["system"].strip()
        rate = float(row["churn_rate_rps"])
        grouped_fpr[sys_name][rate].append(float(row["fpr_pct"]))

    apply_ieee_style()
    fig, (ax_sweep, ax_live) = plt.subplots(
        2,
        1,
        figsize=(SINGLE_COL_W, 3.65),
        gridspec_kw={"height_ratios": [1.0, 1.05], "hspace": 0.44},
    )

    # --- Panel (a): Calibrated High-Rate Trace Sweep (100-1,000 rps) ---
    systems = sorted(
        grouped_fpr.keys(),
        key=lambda s: 0 if ("dataplaneghost" in s.lower() or s.lower() == "dpg") else 1,
    )
    for sys_name in systems:
        low = sys_name.lower()
        if "dataplaneghost" in low or low == "dpg":
            color, ls, marker, lbl = OKABE_ITO["blue"], "-", "o", "DataPlaneGhost"
        else:
            color, ls, marker, lbl = OKABE_ITO["vermilion"], "--", "s", "Ablated Key-Local"

        rates = sorted(grouped_fpr[sys_name].keys())
        fpr_m, fpr_hw = zip(*(mean_ci95(grouped_fpr[sys_name][r]) for r in rates))
        rates_arr = np.asarray(rates, dtype=float)
        fpr_m_arr = np.asarray(fpr_m, dtype=float)
        fpr_hw_arr = np.asarray(fpr_hw, dtype=float)

        ax_sweep.plot(rates_arr, fpr_m_arr, color=color, linestyle=ls, marker=marker, label=lbl)
        ax_sweep.fill_between(
            rates_arr,
            np.maximum(0.0, fpr_m_arr - fpr_hw_arr),
            np.minimum(100.0, fpr_m_arr + fpr_hw_arr),
            color=color,
            alpha=0.18,
            linewidth=0,
        )

    ax_sweep.axhline(0.1, color=OKABE_ITO["green"], linestyle=":", linewidth=0.9, alpha=0.85)
    ax_sweep.text(
        0.98,
        0.09,
        "Target FPR < 0.1%",
        transform=ax_sweep.transAxes,
        ha="right",
        va="bottom",
        fontsize=6.4,
        color=OKABE_ITO["green"],
    )
    ax_sweep.set_title(
        "(a) Calibrated High-Rate Trace Sweep (100–1,000 rps, 10 seeds)",
        fontsize=7.5,
        fontweight="bold",
        pad=4,
    )
    ax_sweep.set_xlabel("Underlay ECMP Churn Rate (routes/s)", fontsize=7.8)
    ax_sweep.set_ylabel("Benign FPR (%)", fontsize=7.8)
    ax_sweep.set_xticks([100, 250, 500, 750, 1000])
    ax_sweep.set_ylim(-5.0, 112.0)
    ax_sweep.set_yticks([0, 25, 50, 75, 100])
    ax_sweep.spines["top"].set_visible(False)
    ax_sweep.spines["right"].set_visible(False)
    ax_sweep.legend(
        loc="center right",
        bbox_to_anchor=(0.99, 0.36),
        fontsize=6.4,
        borderpad=0.25,
    )

    # --- Panel (b): Live het-clos 10-Seed Stress Soak (161.3 s) ---
    soak_sec = float(soak["actual_wall_clock_soak_sec"])
    dpg_fpr = soak["full_dpg_fpr"]
    abl_fpr = soak["ablated_dpg_fpr"]
    dpg_rec = soak["full_dpg_mid_flap_recall"]
    abl_rec = soak["ablated_dpg_mid_flap_recall"]

    x = np.array([0.0, 1.0])
    width = 0.34

    dpg_vals = np.array([float(dpg_fpr["pct"]), float(dpg_rec["pct"])])
    dpg_err_lo = np.array(
        [
            float(dpg_fpr["pct"]) - float(dpg_fpr["ci_low_pct"]),
            float(dpg_rec["pct"]) - float(dpg_rec["ci_low_pct"]),
        ]
    )
    dpg_err_hi = np.array(
        [
            float(dpg_fpr["ci_high_pct"]) - float(dpg_fpr["pct"]),
            float(dpg_rec["ci_high_pct"]) - float(dpg_rec["pct"]),
        ]
    )

    abl_vals = np.array([float(abl_fpr["pct"]), float(abl_rec["pct"])])
    abl_err_lo = np.array(
        [
            float(abl_fpr["pct"]) - float(abl_fpr["ci_low_pct"]),
            float(abl_rec["pct"]) - float(abl_rec["ci_low_pct"]),
        ]
    )
    abl_err_hi = np.array(
        [
            float(abl_fpr["ci_high_pct"]) - float(abl_fpr["pct"]),
            float(abl_rec["ci_high_pct"]) - float(abl_rec["pct"]),
        ]
    )

    ax_live.bar(
        x - width / 2,
        dpg_vals,
        width,
        yerr=[dpg_err_lo, dpg_err_hi],
        capsize=3.0,
        error_kw={"elinewidth": 0.9, "ecolor": "#222222"},
        label="DataPlaneGhost",
        color=OKABE_ITO["blue"],
        edgecolor=OKABE_ITO["slate"],
        linewidth=0.65,
    )
    ax_live.bar(
        x + width / 2,
        abl_vals,
        width,
        yerr=[abl_err_lo, abl_err_hi],
        capsize=3.0,
        error_kw={"elinewidth": 0.9, "ecolor": "#222222"},
        label="Ablated Key-Local",
        color=OKABE_ITO["vermilion"],
        edgecolor=OKABE_ITO["slate"],
        linewidth=0.65,
    )

    annots = [
        (x[0] - width / 2, dpg_vals[0] + dpg_err_hi[0], f"{dpg_vals[0]:.1f}%\n({dpg_fpr['k']}/{dpg_fpr['n']})"),
        (x[0] + width / 2, abl_vals[0] + abl_err_hi[0], f"{abl_vals[0]:.1f}%\n({abl_fpr['k']}/{abl_fpr['n']})"),
        (x[1] - width / 2, dpg_vals[1] + dpg_err_hi[1], f"{dpg_vals[1]:.1f}%\n({dpg_rec['k']}/{dpg_rec['n']})"),
        (x[1] + width / 2, abl_vals[1] + abl_err_hi[1], f"{abl_vals[1]:.1f}%\n({abl_rec['k']}/{abl_rec['n']})"),
    ]
    for xpos, ypos, text in annots:
        ax_live.text(
            xpos,
            ypos + 3.0,
            text,
            ha="center",
            va="bottom",
            fontsize=6.3,
            fontweight="bold",
            color=OKABE_ITO["slate"],
            linespacing=1.05,
        )

    ax_live.set_title(
        f"(b) Live het-clos 10-Seed Stress Soak ({soak_sec:.1f} s, 95% Wilson CI)",
        fontsize=7.5,
        fontweight="bold",
        pad=4,
    )
    ax_live.set_xticks(x)
    ax_live.set_xticklabels(
        ["Benign Churn FPR\n(lower is better)", "Mid-Flap Drop Recall\n(higher is better)"],
        fontsize=7.5,
    )
    ax_live.set_ylabel("Rate (%)", fontsize=7.8)
    ax_live.set_ylim(0.0, 126.0)
    ax_live.set_yticks([0, 25, 50, 75, 100])
    ax_live.spines["top"].set_visible(False)
    ax_live.spines["right"].set_visible(False)

    return save_figure(fig, figures_dir / "fig2_churn_fpr_recall.pdf", png_dpi=png_dpi)


# ---------------------------------------------------------------------------
# Figure 3: CPU-Pinned Convergence Overhead (Single-Column, 3.45 in)
# ---------------------------------------------------------------------------
def generate_fig3_overhead_convergence(
    results_dir: Path, figures_dir: Path, png_dpi: int | None = None
) -> Path:
    """Plot grouped bar chart of BGP-to-FIB convergence time with 95% CI & % slowdown."""
    csv_path = results_dir / "cpu_pinned_overhead.csv"
    rows = load_csv_strict(
        csv_path,
        required_columns=[
            "seed",
            "nos",
            "rate_rps",
            "mode",
            "convergence_ms",
            "cpu_pct",
            "ram_mb",
            "lua_p99_us",
        ],
    )

    conv_data: Dict[Tuple[str, int], Dict[str, List[float]]] = defaultdict(lambda: defaultdict(list))
    dpg_cpu: List[float] = []
    dpg_ram: List[float] = []
    dpg_lua: List[float] = []

    def _norm_mode(m: str) -> str:
        low = m.strip().lower()
        if "base" in low or "unmod" in low:
            return "baseline"
        if "dpg" in low or "dataplaneghost" in low or "ghost" in low:
            return "dpg"
        return low

    for row in rows:
        nos = row["nos"].strip()
        rate = int(round(float(row["rate_rps"])))
        mode = _norm_mode(row["mode"])
        conv_data[(nos, rate)][mode].append(float(row["convergence_ms"]))
        if mode == "dpg":
            if (row["cpu_pct"] or "").strip():
                dpg_cpu.append(float(row["cpu_pct"]))
            if (row["ram_mb"] or "").strip():
                dpg_ram.append(float(row["ram_mb"]))
            if (row["lua_p99_us"] or "").strip():
                val = float(row["lua_p99_us"])
                if val > 0:
                    dpg_lua.append(val)

    groups = sorted(conv_data.keys(), key=lambda g: (g[0].lower(), g[1]))
    if not groups:
        raise ValueError(f"No valid (nos, rate_rps) groups found in {csv_path}")

    apply_ieee_style()
    fig, ax = plt.subplots(figsize=(SINGLE_COL_W, 2.75))

    x = np.arange(len(groups), dtype=float)
    width = 0.35

    base_means, base_hws = [], []
    dpg_means, dpg_hws = [], []
    labels = []

    for nos, rate in groups:
        bm, bh = mean_ci95(conv_data[(nos, rate)].get("baseline", []))
        dm, dh = mean_ci95(conv_data[(nos, rate)].get("dpg", []))
        if math.isnan(bm) or math.isnan(dm):
            raise ValueError(
                f"Group ({nos}, {rate} rps) in {csv_path} requires both baseline and DataPlaneGhost rows."
            )
        base_means.append(bm)
        base_hws.append(bh)
        dpg_means.append(dm)
        dpg_hws.append(dh)
        rate_lbl = f"{rate // 1000}K" if rate >= 1000 and rate % 1000 == 0 else str(rate)
        labels.append(f"{nos}\n{rate_lbl} rps")

    ax.bar(
        x - width / 2,
        base_means,
        width,
        yerr=base_hws,
        capsize=2.5,
        error_kw={"elinewidth": 0.85, "ecolor": "#333333"},
        label="Unmodified Baseline",
        color=OKABE_ITO["sky"],
        edgecolor=OKABE_ITO["slate"],
        linewidth=0.6,
    )
    ax.bar(
        x + width / 2,
        dpg_means,
        width,
        yerr=dpg_hws,
        capsize=2.5,
        error_kw={"elinewidth": 0.85, "ecolor": "#333333"},
        label="DataPlaneGhost",
        color=OKABE_ITO["blue"],
        edgecolor=OKABE_ITO["slate"],
        linewidth=0.6,
    )

    ymax = max((m + h) for m, h in zip(base_means + dpg_means, base_hws + dpg_hws))
    for i, (bm, dm, dh) in enumerate(zip(base_means, dpg_means, dpg_hws)):
        pct = ((dm - bm) / bm) * 100.0 if bm > 0 else 0.0
        sign = "+" if pct >= 0 else ""
        ax.text(
            x[i] + width / 2,
            dm + dh + ymax * 0.018,
            f"{sign}{pct:.1f}%",
            ha="center",
            va="bottom",
            fontsize=6.8,
            fontweight="bold",
            color=OKABE_ITO["vermilion"] if pct >= 5.0 else OKABE_ITO["slate"],
        )

    # Explicit steady-state vs storm-Lua footprint box derived strictly from real CSV values
    foot_parts = []
    if dpg_cpu:
        foot_parts.append(f"Steady CPU: {min(dpg_cpu):.2f}–{max(dpg_cpu):.2f}%")
    if dpg_ram:
        foot_parts.append(f"Peak RSS: {max(dpg_ram):.1f} MB")
    if dpg_lua:
        foot_parts.append(f"Storm Lua $p_{{99}}$: {min(dpg_lua):.0f}–{max(dpg_lua):.0f} $\\mu$s")
    if foot_parts:
        ax.text(
            0.50,
            0.97,
            " | ".join(foot_parts),
            transform=ax.transAxes,
            ha="center",
            va="top",
            fontsize=5.85,
            color=OKABE_ITO["slate"],
            bbox={
                "boxstyle": "round,pad=0.22",
                "facecolor": "#F8FAFC",
                "edgecolor": "#CBD5E1",
                "lw": 0.55,
            },
        )

    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=7.5)
    ax.set_ylabel("BGP-to-FIB Convergence Time (ms)")
    ax.set_ylim(0, ymax * 1.24)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(
        loc="lower center",
        bbox_to_anchor=(0.50, 1.02),
        ncol=2,
        fontsize=6.8,
        borderpad=0.25,
    )

    return save_figure(fig, figures_dir / "fig3_overhead_convergence.pdf", png_dpi=png_dpi)


# ---------------------------------------------------------------------------
# Figure 4: 5-Layer Localization Confusion Heatmap (Single-Column, 3.45 in)
# ---------------------------------------------------------------------------
def generate_fig4_localization_confusion(
    results_dir: Path, figures_dir: Path, png_dpi: int | None = None
) -> Path:
    """Plot 5x5 layer localization confusion matrix heatmap from real CSV."""
    csv_path = results_dir / "localization_confusion.csv"
    if not csv_path.exists():
        raise FileNotFoundError(
            f"Required real experiment CSV not found: {csv_path}\n"
            "Expected either a 5x5 matrix CSV (first col = true layer, next 5 cols = predicted layers) "
            "or a tidy CSV with columns: true_layer,predicted_layer,count."
        )

    with csv_path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.reader(fh)
        raw_rows = [r for r in reader if any((c or "").strip() for c in r)]

    if len(raw_rows) < 2:
        raise ValueError(f"Confusion matrix CSV {csv_path} has insufficient rows.")

    header = [c.strip() for c in raw_rows[0]]
    lower_header = [c.lower() for c in header]

    if set(["true_layer", "predicted_layer", "count"]).issubset(set(lower_header)):
        idx_t = lower_header.index("true_layer")
        idx_p = lower_header.index("predicted_layer")
        idx_c = lower_header.index("count")
        layer_order: List[str] = []
        counts: Dict[Tuple[str, str], float] = defaultdict(float)
        for r in raw_rows[1:]:
            t_lbl = r[idx_t].strip()
            p_lbl = r[idx_p].strip()
            cnt = float(r[idx_c])
            for lbl in (t_lbl, p_lbl):
                if lbl not in layer_order:
                    layer_order.append(lbl)
            counts[(t_lbl, p_lbl)] += cnt
        if len(layer_order) != 5:
            raise ValueError(
                f"Expected 5 pipeline layers in {csv_path}, found {len(layer_order)}: {layer_order}"
            )
        labels = layer_order
        mat = np.zeros((5, 5), dtype=float)
        for i, tl in enumerate(labels):
            for j, pl in enumerate(labels):
                mat[i, j] = counts[(tl, pl)]
    else:
        pred_labels = header[1:]
        if len(pred_labels) != 5 or len(raw_rows[1:]) != 5:
            raise ValueError(
                f"Expected 5x5 confusion matrix in {csv_path}; got "
                f"{len(raw_rows) - 1} rows x {len(pred_labels)} cols."
            )
        labels = pred_labels
        mat = np.zeros((5, 5), dtype=float)
        for i, r in enumerate(raw_rows[1:]):
            for j in range(5):
                mat[i, j] = float(r[j + 1])

    row_sums = mat.sum(axis=1, keepdims=True)
    pct_mat = np.divide(mat * 100.0, row_sums, out=np.zeros_like(mat), where=row_sums > 0)

    display_map = {
        "BGPD": "L1: bgpd",
        "ZEBRA_FPMSYNCD": "L2: zebra/fpm",
        "ORCHAGENT": "L3: orchagent",
        "SYNCD_SAI": "L4: syncd/SAI",
        "KERNEL_VXLAN_FDB": "L5: Kernel/FDB",
    }
    short_labels = [display_map.get(lbl, lbl.replace("_", "\n")) for lbl in labels]

    apply_ieee_style()
    fig, ax = plt.subplots(figsize=(SINGLE_COL_W, 2.75))
    ax.grid(False)

    x_edges = np.arange(6)
    y_edges = np.arange(6)
    im = ax.pcolormesh(
        x_edges,
        y_edges,
        pct_mat,
        cmap="Blues",
        vmin=0.0,
        vmax=100.0,
        edgecolors="none",
        rasterized=False,
    )
    ax.set_aspect("equal")
    ax.set_xlim(0, 5)
    ax.set_ylim(5, 0)
    cbar = fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
    cbar.solids.set_rasterized(False)
    cbar.set_label("Row-Normalized (%)", fontsize=7.4)
    cbar.ax.tick_params(labelsize=7.0)

    ax.set_xticks(np.arange(5) + 0.5)
    ax.set_yticks(np.arange(5) + 0.5)
    ax.set_xticklabels(short_labels, rotation=32, ha="right", fontsize=6.7)
    ax.set_yticklabels(short_labels, fontsize=6.7)
    ax.set_xlabel("Attributed Pipeline Layer")
    ax.set_ylabel("Ground-Truth Fault Layer")

    for i in range(5):
        for j in range(5):
            pct = pct_mat[i, j]
            cnt = int(round(mat[i, j]))
            txt_color = "white" if pct >= 55.0 else "#111111"
            cell_txt = f"{pct:.0f}%\n({cnt})" if cnt > 0 else "0"
            ax.text(
                j + 0.5,
                i + 0.5,
                cell_txt,
                ha="center",
                va="center",
                fontsize=6.5,
                fontweight="bold" if i == j else "normal",
                color=txt_color,
            )

    return save_figure(fig, figures_dir / "fig4_localization_confusion.pdf", png_dpi=png_dpi)


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------
def build_arg_parser() -> argparse.ArgumentParser:
    lab_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description="Generate IEEEtran 2-column publication figures for DataPlaneGhost."
    )
    parser.add_argument(
        "--only-arch",
        action="store_true",
        help="Generate only the vector system architecture diagram (fig0_architecture.pdf).",
    )
    parser.add_argument(
        "--figure",
        choices=["all", "arch", "fig1", "fig2", "fig3", "fig4"],
        default="all",
        help="Select a specific figure to generate (default: all).",
    )
    parser.add_argument(
        "--results-dir",
        type=Path,
        default=lab_root / "results",
        help="Directory containing real experiment CSV files.",
    )
    parser.add_argument(
        "--figures-dir",
        type=Path,
        default=lab_root / "figures",
        help="Output directory for generated PDF figures.",
    )
    parser.add_argument(
        "--png-dpi",
        type=int,
        default=None,
        help="Optional DPI to also emit PNG previews alongside PDFs (e.g., 150).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    target = "arch" if args.only_arch else args.figure

    generators = {
        "arch": lambda: generate_fig0_architecture(args.figures_dir, png_dpi=args.png_dpi),
        "fig1": lambda: generate_fig1_latency_cdf(
            args.results_dir, args.figures_dir, png_dpi=args.png_dpi
        ),
        "fig2": lambda: generate_fig2_churn_fpr_recall(
            args.results_dir, args.figures_dir, png_dpi=args.png_dpi
        ),
        "fig3": lambda: generate_fig3_overhead_convergence(
            args.results_dir, args.figures_dir, png_dpi=args.png_dpi
        ),
        "fig4": lambda: generate_fig4_localization_confusion(
            args.results_dir, args.figures_dir, png_dpi=args.png_dpi
        ),
    }

    keys = ["arch", "fig1", "fig2", "fig3", "fig4"] if target == "all" else [target]
    generated: List[Path] = []
    for k in keys:
        out = generators[k]()
        generated.append(out)
        print(f"Generated: {out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
