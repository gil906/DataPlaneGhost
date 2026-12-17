<div align="center">

# 👻 DataPlaneGhost

### Runtime Control-to-FIB Divergence Verification for Multi-Tenant EVPN/VXLAN Fabrics

*When BGP says every session is green, but tenant packets are silently disappearing into the fabric.*

[![Venue](https://img.shields.io/badge/IEEE%20TNSM-Manuscript%20Artifact-00629B?style=flat-square)](paper/DataPlaneGhost_IEEE_TNSM.pdf)
[![License: MIT](https://img.shields.io/badge/License-MIT-2ea44f?style=flat-square)](LICENSE)
[![NOS](https://img.shields.io/badge/NOS-FRR%2010.7.1%20%2B%20SONiC--vs-blue?style=flat-square)](#reproducing-the-artifact)
[![Lab](https://img.shields.io/badge/Containerlab-v0.83.0-orange?style=flat-square)](topologies/)
[![eBPF](https://img.shields.io/badge/eBPF-CO--RE%20BTF-6f42c1?style=flat-square)](src/ebpf/)

[Why We Built This](#why-we-built-this) · [How It Works](#how-it-works) · [Experimental Results](#experimental-results) · [Repository Map](#repository-map) · [Quick Start](#reproducing-the-artifact) · [Citation](#citation)

</div>

<p align="center">
  <img src="docs/images/silent_blackhole_hero.jpg" alt="Silent data-plane blackhole under a healthy BGP control plane, detected out-of-band by DataPlaneGhost" width="96%">
  <br>
  <sub><em>The problem in one picture: BGP adjacencies stay Established and RIBs look healthy, while a silent FIB/SAI programming fault blackholes traffic. DataPlaneGhost reconciles control-plane intent against real forwarding state out-of-band.</em></sub>
</p>

---

## Why We Built This

If you have ever operated a multi-tenant EVPN/VXLAN leaf-spine fabric—especially for cloud or AI training clusters—you probably know the worst kind of outage: **the silent one**.

Every eBGP/iBGP session is `Established`. `show bgp l2vpn evpn` looks completely normal. Static configuration verifiers report zero policy errors. Yet packets are dropping on the floor somewhere between `bgpd`, `zebra`, Linux Netlink queues, SONiC `orchagent`/`syncd`, and the programmed FIB or `ASIC_DB` forwarding graph. Prior control-plane-only monitors like GhostBuster document an empirical **37% data-plane blind spot** for exactly this class of failure.

Meanwhile, the usual workarounds fall short in production:
- **Periodic CLI/Redis polling (e.g., every 10 s)** is too slow (`p50 = 5.44 s`, `p99 = 9.76 s`) and burns switch CPU during route storms.
- **Non-atomic multi-table reads on SONiC `ASIC_DB`** suffer from torn OID references during updates—triggering up to **99.7% false positives** under churn.
- **Per-packet eBPF hot-path hooks** add forwarding overhead where operators can least afford it.

**DataPlaneGhost** closes that gap. It runs as a lightweight, zero-hot-path sidecar that continuously verifies equivalence between BGP EVPN/underlay Loc-RIB intent and programmed Linux FIB/VXLAN FDB or SONiC `ASIC_DB` forwarding state up to the SAI commit boundary—catching silent blackholes in tens of milliseconds without touching the packet fast path.

---

## Headline Results

Evaluated across digest-pinned 20- and 24-container **FRR 10.7.1** and **SONiC-vs** Containerlab Clos fabrics (10 seeds per experiment):

| Metric | DataPlaneGhost | Baseline / Comparison | Takeaway |
| :--- | :---: | :---: | :--- |
| **Data-Plane Fault Recall** | **100.0%** (`110/110`, 95% CI `96.6–100%`) | Control-plane-only misses 37% | Catches every injected silent divergence (`F1–F7`, `B1–B7`) |
| **Detection Latency (`p50` / `p99`)** | **36.7 ms** / **112.0 ms** | `5.44 s` / `9.76 s` (10 s polling) | **~148× faster** median detection, well under 500 ms SLA |
| **5-Layer Fault Localization** | **100.0%** (`150/150`) | Manual triage across daemons | Pinpoints exact layer: `bgpd`, `zebra`, `orchagent`, `syncd`, or `Kernel/FDB` |
| **Torn-OID False Positives (`F6`)** | **0.0%** (`0/1,998`) | `99.7%` (non-atomic Redis reads) | Atomic 4-hop Lua resolver (`≤ 7 HGETALL`, `15.0 µs` median) |
| **Benign Churn FPR (`F7`)** | **0.0%** (`0/1,200`) | `100.0%` (ablated key-local) | Zero alert storms under 100–1,000 rps underlay ECMP churn |
| **Mid-Flap Drop Recall (`F7`)** | **100.0%** (`50/50`) | `0.0%` (naive suppression) | Still catches real drops during simultaneous 300 ms overlay flaps |
| **Convergence Slowdown** | **≤ 1.98%** (`0.14–0.34%` steady CPU) | Unmodified switch baseline | `44.7 MB` peak RSS, zero hot-path kernel probes |

---

## How It Works

DataPlaneGhost watches the unmodified 5-layer switch pipeline from the side, combining three ideas that make runtime verification both fast and quiet under churn:

<p align="center">
  <img src="docs/images/verification_pipeline.jpg" alt="DataPlaneGhost 5-stage verification pipeline with zero hot-path overhead" width="96%">
  <br>
  <sub><em>End-to-end 5-stage observation flow: verification runs completely off the packet forwarding fast path.</em></sub>
</p>

### 1. Zero-Hot-Path Telemetry
- **Control Plane (`L1`):** Streams post-decision EVPN Type-2/3/5 and underlay VTEP intent via **RFC 9069 BMP Loc-RIB** (`src/bmp_collector.py`).
- **Linux Kernel (`L2/L5`):** Listens to non-blocking **RTNETLINK** multicast with automatic `ENOBUFS` `NLM_F_DUMP` recovery (`src/rtnl_collector.py`), paired with **CO-RE BTF `libbpf`** probes (`src/ebpf/`) attached *only* to control-path mutations (`fexit` on FIB/FDB updates) and error drops (`kfree_skb_reason`). Zero hooks on `vxlan_xmit` or `fib_table_lookup`.
- **SONiC `ASIC_DB` (`L3/L4`):** Subscribes to 4 key prefixes (`ROUTE`, `FDB`, `NHG`, `TUNNEL`) without touching `COUNTERS_DB`, backed by a lightweight 5 s per-VRF Merkle reconciler (`< 20 KB/s` per switch).

### 2. Atomic 4-Hop SONiC SAI Graph Homomorphism
SONiC splits a single EVPN forwarding entry across 6 `ASIC_DB` tables linked by opaque Object IDs (OIDs). Reading them across multiple round trips tears under route updates. DataPlaneGhost executes a **single-key 4-hop atomic Redis Lua script** (`src/sonic_lua_resolver.lua`, `≤ 7 HGETALL` ops, `15.0 µs` quiescent median) that collapses the live OID chain into an OID-invariant canonical tuple:

```mermaid
flowchart LR
    R["1. ROUTE_ENTRY<br/>(VRF + Prefix)"] -->|"NHG OID"| G["2. NEXT_HOP_GROUP<br/>(ECMP Group)"]
    G -->|"Member OIDs"| M["3. NHG_MEMBER<br/>(Active Paths)"]
    M -->|"NH OID"| N["4. NEXT_HOP<br/>(VNI + Router MAC)"]
    N -->|"Tunnel OID"| T["5. TUNNEL_ENTRY<br/>(Remote VTEP IP)"]
    N -.->|"Overlay MAC"| F["6. FDB_ENTRY<br/>(L2 Bridge Table)"]
    T --> C["Canonical Tuple c(k)<br/>(vrf, vni, prefix, NH multiset, VTEP, RMAC)"]
    F --> C
```

### 3. Reverse-Causal Bounded-Window Verification
Underlay VTEP changes affect hundreds of dependent EVPN overlay routes at once. Naive per-key timers panic during underlay ECMP convergence. DataPlaneGhost tracks reverse dependencies (`RevDep(u)`) linking each underlay VTEP/neighbor update to its dependent EVPN Type-2/5 keys, and evaluates **Bounded-Window State-Inclusion Equivalence** over switch-local `CLOCK_MONOTONIC` timestamps with a 2 s anti-churn liveness guard (`src/verifier.py`).

<p align="center">
  <img src="docs/images/fig0_architecture.png" alt="Detailed DataPlaneGhost cross-layer architecture diagram" width="96%">
  <br>
  <sub><em>Detailed architecture from the IEEE TNSM paper: unmodified 5-layer switch pipeline (top), zero-hot-path telemetry sidecar (middle), and cross-layer differential verifier engine (bottom).</em></sub>
</p>

---

## Experimental Results

All plots below are generated directly from the raw CSV/JSON artifacts in [`results/`](results/) via [`scripts/generate_figures.py`](scripts/generate_figures.py).

### Sub-120 ms Detection & Zero Alert Storms Under Churn

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/images/fig1_detection_latency_cdf.png" alt="Detection Latency Empirical CDF" width="100%">
      <br>
      <sub><b>Figure 1 — Detection Latency CDF (n = 110):</b> DPG catches faults at <code>p50 = 36.7 ms</code> / <code>p99 = 112.0 ms</code> across FRR Linux and SONiC-vs vs. <code>5.44 s</code> / <code>9.76 s</code> for 10 s periodic polling.</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/images/fig2_churn_fpr_recall.png" alt="Churn FPR and Mid-Flap Recall" width="100%">
      <br>
      <sub><b>Figure 2 — High-Rate Churn & Live Stress Soak:</b> <code>0.0%</code> benign FPR up to 1,000 rps underlay churn while maintaining <code>100.0%</code> (50/50) mid-flap fault recall.</sub>
    </td>
  </tr>
</table>

### Negligible Convergence Overhead & Exact 5-Layer Attribution

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/images/fig3_overhead_convergence.png" alt="BGP-to-FIB Convergence Overhead" width="100%">
      <br>
      <sub><b>Figure 3 — CPU-Pinned Convergence Overhead:</b> <code>≤ 1.98%</code> slowdown at 5K–10K rps on 2-vCPU leaves, with <code>0.14–0.34%</code> steady CPU and <code>44.7 MB</code> peak RSS.</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/images/fig4_localization_confusion.png" alt="5-Layer Fault Localization Confusion Matrix" width="100%">
      <br>
      <sub><b>Figure 4 — 5-Layer Localization Matrix (n = 150):</b> <code>100%</code> exact attribution across <code>L1: bgpd</code>, <code>L2: zebra/fpm</code>, <code>L3: orchagent</code>, <code>L4: syncd/SAI</code>, and <code>L5: Kernel/FDB</code>.</sub>
    </td>
  </tr>
</table>

---

## Repository Map

| Directory | What's Inside |
| :--- | :--- |
| [`src/`](src/) | Core collectors (`bmp_collector.py`, `rtnl_collector.py`, `sonic_asic_collector.py`), atomic 4-hop Lua resolver (`sonic_lua_resolver.lua`), CO-RE BTF `libbpf` probes (`src/ebpf/`), and Reverse-Causal Verifier (`verifier.py`). |
| [`topologies/`](topologies/) | Digest-pinned Containerlab v0.83.0 Clos topologies (`het_clos.clab.yml`, `stress_clos.clab.yml`, `scale_clos.clab.yml`) and switch configs. |
| [`benchmarks/`](benchmarks/) | Historical bug replay harnesses (`B1–B7`), authentic fault injectors (`F1–F7`), `LD_PRELOAD` SAI wrapper (`sai_wrapper/`), 4 comparison baselines, and 10-seed sweep runners. |
| [`results/`](results/) | Complete raw JSON/CSV experiment outputs, `pinned_manifest.json`, frozen Python requirements, and `repro_audit.md`. |
| [`scripts/`](scripts/) | Live Gate-1 fabric verification and deterministic vector figure generator (`generate_figures.py`). |
| [`figures/`](figures/) | Publication-grade vector PDF figures (`fig0`–`fig4`) used directly in the IEEE manuscript. |
| [`paper/`](paper/) | Official 2-column `IEEEtran` LaTeX source (`DataPlaneGhost_IEEE_TNSM.tex`), `references.bib`, compiled PDF, and compliance audit. |
| [`tests/`](tests/) | Fast unit test suite (`test_engine_unit.py`) for the verifier, canonicalization, and Lua/SAI logic. |

---

## Reproducing the Artifact

### 1. Run the Unit Test Suite (No Containerlab Required)
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r results/requirements_frozen.txt
pytest -v tests/test_engine_unit.py
```

### 2. Build the CO-RE BTF eBPF Probes
Requires Linux kernel with BTF enabled (`/sys/kernel/btf/vmlinux`), `clang`, `libbpf-dev`, and `bpftool`:
```bash
make -C src/ebpf
```

### 3. Regenerate All Paper Figures from Raw Data
```bash
python3 scripts/generate_figures.py
```

### 4. Recompile the IEEE TNSM Manuscript
```bash
make -C paper
```

> **Live Fabric Sweeps:** To replay the full 20- and 24-container FRR/SONiC-vs experiments, install Containerlab `v0.83.0` and Docker, then see `topologies/` and `benchmarks/` along with `results/pinned_manifest.json` for exact image digests.

---

## Authors & Citation

- **Gilbert De Leon** — Independent Researcher · ORCID: [0009-0000-6375-2961](https://orcid.org/0009-0000-6375-2961)
- **Jagan Mohan Reddy Peddabavi** — Independent Researcher · ORCID: [0009-0001-3161-4334](https://orcid.org/0009-0001-3161-4334)

If you use DataPlaneGhost or our EVPN/VXLAN fault benchmarks in your work, please cite:

```bibtex
@article{deleon2026dataplaneghost,
  author  = {De Leon, Gilbert and Peddabavi, Jagan Mohan Reddy},
  title   = {DataPlaneGhost: Runtime Control-to-FIB Divergence Verification for Multi-Tenant EVPN/VXLAN Data-Center Fabrics},
  journal = {IEEE Transactions on Network and Service Management (TNSM)},
  year    = {2026},
  note    = {Manuscript under review. Artifact: https://github.com/gil906/DataPlaneGhost}
}
```

## License

Released under the [MIT License](LICENSE).
