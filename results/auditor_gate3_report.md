# Gate 3 Independent Scientific Audit Report (Agent 4 / Reviewer #2)

**Audit Timestamp (UTC)**: `2026-12-17T05:56Z`
**Auditor**: Agent 4 — Independent Scientific Auditor & Reviewer #2
**Scope**: Complete read-only verification of all 7 Pre-Gate 2 blocker fixes in `/mnt/media/ieee/lab/benchmarks/`, independent Python recomputation of every raw CSV/JSON in `/mnt/media/ieee/lab/results/`, schema compatibility audit against `/mnt/media/ieee/lab/scripts/generate_figures.py`, and mandatory manuscript honesty directives for Agent 5 (`paper-packager`).

## GATE 3 SIGN-OFF: APPROVED
*(Approved to proceed to Agent 5 `paper-packager`, conditional on applying the 5 Mandatory Figure & Manuscript Fixes in Section 4 — zero Gate 3 experiment re-runs are required.)*

---

## 1. Verification of All 7 Pre-Gate 2 Blocker Fixes

| Pre-Gate 2 Blocker | Verified Fix in Code & Raw Artifacts | Status |
|---|---|---|
| **B1: F6 `AttributeError` + artificial `600 us` non-atomic sleep** | `benchmarks/fault_injectors.py` uses `res.server_latency_us`, `res.latency_us`, `res.canonical`. `results/f6_torn_oid_10seed.json` confirms `inter_hop_delay_sec: 0.0`, `writer_sleep_sec: 0.0` across all 10 seeds: **0/1,998** atomic Lua torn reads (`0.0%`, max `7` HGETALL ops `<= 8`) vs **658/660** (`99.70%`) natural multi-RTT torn reads. | **FIXED & VERIFIED** |
| **B2: Mocked F2 (`asic_present=False`) & disconnected collectors** | ctypes shortcut removed; `gate2_faults_smoke.json` confirms real unmodified `syncd` ran with `syncd_ld_preload_mapped: true`, intercepted `create_route_entry` returning genuine `-13` (`SAI_STATUS_TABLE_FULL`), left `asic_db_keys_for_rejected_prefix: []`, and was detected end-to-end via `SonicAsicCollector.read_key_atomic()` (`SYNCD_SAI`). F1/F3/F4/F5 use live `RTNLCollector` (`execution_mode: live_fabric`) with monotonic fault-to-alert timing. B6/B7 run end-to-end via live `SonicAsicCollector` Pub/Sub + Lua `EVALSHA`. | **FIXED & VERIFIED** |
| **B3: Broken B2 heredoc & weak raw `HSET` in B5** | B2 fixed (`flap_rc: 0`) on exact pre-fix `quay.io/frrouting/frr:8.1.0` (`a1d7f968549d`) and honestly recorded `reproduced: false`. B5 learned dynamic MAC `02:B5:10:01:00:55` via real host ping, verified `ASIC_STATE:SAI_OBJECT_TYPE_FDB_ENTRY` existed prior to `fdbclear -v 101`, and confirmed via Lua `EVALSHA` (`2` ops) that the exact SAI FDB key remained stranded. | **FIXED & VERIFIED** |
| **B4: F7 offline simulation conflated with live churn** | Separated into (a) **Live Fabric F7 Soak** (`f7_live_soak_summary.json`, `execution_mode: live_fabric`, `161.34 s` wall-clock across 10 seeds, `750` live churn events, `1,200` benign evaluations, `50` live mid-flap drops) and (b) **Calibrated High-Rate Trace Sweep** (`f7_churn_sweep.csv`, `execution_mode=calibrated_trace_sim`, 100–1,000 rps). | **FIXED & VERIFIED** |
| **B5: Hardcoded 45 ms / Poisson 10 s gNMI baseline** | `gate2_baselines_smoke.json` & `stage_a_raw.json` record **30 empirical live full-table dump trials per NOS** (`FRR median 64.64 ms`, `SONiC median 64.36 ms`), evaluated against real live churn timestamps (`55/200 = 27.5%` torn-snapshot FPR) and the 110 live Q2 episodes (`102/110 = 92.73%` recall; `p50 5,442.84 ms`, `p99 9,758.36 ms`), honestly named `"10s Periodic Full-Table Polling"`. | **FIXED & VERIFIED** |
| **B6: Unpinned Batfish tag, missing digests, GhostBuster Q4 mobility bug** | `results/pinned_manifest.json` pins all 5 benchmark images with exact `sha256:` digests (`frr:10.3.0`, `frr:8.1.0`, `netreplica/docker-sonic-vs:20220111`, `docker-sonic-vs:202511`, `batfish/allinone@sha256:54cb0ed94fd9...`). Batfish parsed all `12` Clos routers (`64` BGP rows, `0 -> 8` incompatible on Q1 static AS mismatch). GhostBuster tracks MAC mobility sequence cleanly (`0/500 = 0.0%` Q4 FPR). | **FIXED & VERIFIED** |
| **B7: `libsai_fault.c` 1 s `st_mtime` reload race & `STOP_ON_ERROR`** | `benchmarks/sai_wrapper/libsai_fault.c` tracks `g_cfg_mtime_sec`, `g_cfg_mtime_nsec`, `g_cfg_ino`, `g_cfg_size` and implements `SAI_BULK_OP_ERROR_MODE_STOP_ON_ERROR` (`-23`) uniformly across Route, FDB, and NHG bulk wrappers. | **FIXED & VERIFIED** |

---

## 2. Independent Recomputation & Raw Artifact Verification Table

All 4 raw CSVs contain ZERO NaN/null/corrupt rows (`detection_latency_episodes.csv`: 220 rows; `localization_confusion.csv`: 25 rows; `f7_churn_sweep.csv`: 100 rows; `cpu_pinned_overhead.csv`: 80 rows), and every headline metric in `gate3_master_summary.json` matches independent recomputation to `< 0.001`:

- **DPG Q2 DP-Only Recall**: `110/110` (`100.0%`, Wilson 95% CI `96.63–100.0%`)
- **DPG Q3 Cross-Layer Recall**: `20/20` (`100.0%`, Wilson 95% CI `83.89–100.0%`)
- **GhostBuster U DPG Q1/Q2/Q3**: `40/40`, `110/110`, `20/20` (`100.0%`)
- **DPG Latency (All n=110 / FRR n=50 / SONiC n=60)**: All p50 `36.687 ms`, p95 `100.280 ms`, p99 `112.013 ms`, max `119.153 ms`; FRR p99 `94.079 ms`; SONiC p99 `115.263 ms`
- **10 s Periodic Full-Table Polling**: `102/110` (`92.73%`, CI `86.30–96.27%`), p50 `5,442.84 ms`, p99 `9,758.362 ms`, torn-snapshot FPR `27.5%` (55/200) / `28.5%` empirical avg
- **5-Layer Localization Confusion Matrix**: `150/150` diagonal (`100.0%`, CI `97.50–100.0%`; BGPD 40, ZEBRA_FPMSYNCD 40, ORCHAGENT 20, SYNCD_SAI 10, KERNEL_VXLAN_FDB 40)
- **F6 Torn-OID Gate (10 seeds, 0 ms delay)**: Atomic Lua `0/1,998` (`0.0%`, CI `0.0–0.19%`, max `7` ops, server p50 `34.75 us`, max p99 `95.05 us`, client p50 `530.34 us`) vs Non-Atomic `658/660` (`99.70%`, CI `98.90–99.92%`)
- **F7 Live Fabric Soak (161.34 s, 10 seeds)**: Full DPG FPR `0/1,200` (`0.0%`, CI `0–0.32%`) vs Ablated `1,200/1,200` (`100.0%`); Mid-flap recall Full `50/50` (`100.0%`, CI `92.87–100%`, exact 50-drop mean `415.90 ms`, median of seed medians `416.18 ms`, max `456.11 ms`) vs Ablated `0/50` (`0.0%`)
- **CPU-Pinned (`--cpus=2`) 5K–10K rps Convergence Overhead**: FRR 5K `+1.981%`, FRR 10K `+0.109%`, SONiC 5K `+0.647%`, SONiC 10K `+0.404%` (max `+1.98% < 5%`); Steady CPU `0.142%` (FRR) / `0.340%` (SONiC); Storm-burst CPU `9.76–17.12%`; Peak RSS `44.68 MB`; Merkle 1-diff `0.3311 KB/s` (5K), `0.3496 KB/s` (10K)
- **24-Container `scale-clos` (12 FRR leaves, 5 seeds)**: RAM `0.479 GiB`, Recall `60/60` (`100.0%`, CI `93.98–100%`), Latency p50 `38.77 ms`, p99 `50.975 ms`, Merkle clean `0.102 KB/s`, 1-diff `0.225–0.230 KB/s/switch`

---

## 3. Mandatory Figure Fixes & Manuscript Honesty Directives for Agent 5

1. **Fig. 1 legend**: Rename `"10 s gNMI Polling"` to `"10 s Periodic Polling"`.
2. **Fig. 2 panels**: Panel (a) from `f7_churn_sweep.csv` (*Calibrated Trace Sweep, 100–1,000 rps: FPR 0.0% vs 60.7–99.7%*), Panel (b) from `f7_live_soak_summary.json` (*Live `het-clos` 10-Seed Soak: Benign FPR 0.0% vs 100.0% & Mid-Flap Recall 100.0% [50/50] vs 0.0% [0/50]*).
3. **Fig. 3 inset**: Label explicitly `"Steady CPU: 0.14–0.34% | Peak RSS: 44.7 MB | Storm Lua p99: 39–50 us"` and disclose storm-burst CPU (`9.76–17.12%`) in caption/table.
4. **Fig. 0 badge**: Update `"<20 us (0.0% torn-OID)"` to `"15 us p50 (0.0% torn-OID)"`.
5. **F7 Live Soak Latency**: Quote exact 50-drop mean `415.90 ms` (median of seed medians `416.18 ms`, max `456.11 ms`) rather than the pooled `[p50, max]` summary (`n=20`).
6. **Honesty Disclosures**: Exact `161.3 s` live soak (not 2h), exact episode counts (`110` Q2, `40` Q1, `20` Q3, `150` loc, `50` F7 drops, `60` scale — not 540), dual Lua latency (Gate 1 quiescent `15.0 us` p50 / `47.0 us` p99 vs F6 storm `34.8 us` p50 / up to `95.1 us` p99), dual sidecar CPU (steady `0.14–0.34%` vs storm `9.76–17.12%`), B1–B7 Tier 1/2/3 provenance including honest B2 non-reproduction on `frr:8.1.0`, FRR 10.7.1 BMP EVPN initial-sync hybrid bootstrap quirk, SONiC native `AKE` + 4-prefix client `PSUBSCRIBE`, and live vs calibrated-trace F7 distinction.
