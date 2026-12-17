# DataPlaneGhost: Runtime Control-to-FIB Divergence Verification for Multi-Tenant EVPN/VXLAN Data-Center Fabrics

Reproducible research artifact for the IEEE Transactions on Network and Service Management (TNSM) manuscript:

> **Gilbert De Leon** (ORCID: [0009-0000-6375-2961](https://orcid.org/0009-0000-6375-2961)) and **Jagan Mohan Reddy Peddabavi** (ORCID: [0009-0001-3161-4334](https://orcid.org/0009-0001-3161-4334)), *"DataPlaneGhost: Runtime Control-to-FIB Divergence Verification for Multi-Tenant EVPN/VXLAN Data-Center Fabrics."*

## Key Results (Live 20- & 24-Container FRR 10.7.1 + SONiC-vs Containerlab Fabrics, 10 Seeds)
- **Data-Plane Fault Recall:** `100.0%` (`110/110`, 95% CI `96.6–100.0%`) at `p50 = 36.7 ms`, `p99 = 112.0 ms` (vs. `5.44 s` / `9.76 s` for 10 s periodic polling).
- **5-Layer Fault Localization:** `100.0%` (`150/150`) across BMP Loc-RIB, Zebra/RIB, Netlink/SWSS, Kernel FIB/FDB, and SONiC `ASIC_DB`/SAI.
- **Zero Torn-OID False Positives (F6):** `0.0%` (`0/1,998`) via single-key 4-hop atomic Redis Lua resolver (`<= 7 HGETALL` ops, `15.0 us` quiescent median) vs. `99.7%` non-atomic reads.
- **Zero Churn FPR & 100% Mid-Flap Recall (F7):** `0.0%` churn FPR and `100.0%` mid-flap recall (`50/50`) under simultaneous underlay churn and 300 ms overlay flapping.
- **Convergence Overhead:** `<= 1.98%` slowdown on CPU-pinned (`--cpus=2`) leaves with zero hot-path kernel probes.

## Repository Layout
- `src/` — DataPlaneGhost collectors (`bmp_collector.py`, `rtnl_collector.py`, `sonic_asic_collector.py`), single-key 4-hop Lua resolver (`sonic_lua_resolver.lua`), CO-RE BTF `libbpf` probes (`src/ebpf/`), and Reverse-Causal Bounded-Window Verifier (`verifier.py`).
- `topologies/` — Digest-pinned Containerlab v0.83.0 topologies (`het_clos.clab.yml`, `stress_clos.clab.yml`, `scale_clos.clab.yml`) and switch configs.
- `benchmarks/` — Historical bug replay harnesses (`B1–B7`), authentic fault injectors (`F1–F7`), `LD_PRELOAD` SAI wrapper (`sai_wrapper/`), 4 baselines, and multi-seed sweep runners.
- `results/` — Complete raw JSON/CSV experiment outputs, `pinned_manifest.json`, and `repro_audit.md`.
- `scripts/` — Live Gate 1 verification and vector figure generation (`generate_figures.py`).
- `figures/` — Publication-grade vector PDF figures (`fig0`–`fig4`).
- `paper/` — Official 2-column `IEEEtran` LaTeX source (`DataPlaneGhost_IEEE_TNSM.tex`), `references.bib`, compiled PDF, and compliance audit.
- `tests/` — Unit test suite (`test_engine_unit.py`).

## Quick Start
```bash
# 1. Create Python environment & run unit tests
python3 -m venv .venv && source .venv/bin/activate
pip install -r results/requirements_frozen.txt
pytest -v tests/test_engine_unit.py

# 2. Build CO-RE BTF eBPF probes (requires clang, libbpf-dev, bpftool, kernel BTF)
make -C src/ebpf

# 3. Regenerate all vector figures from raw CSVs in results/
python3 scripts/generate_figures.py

# 4. Recompile the IEEE TNSM manuscript
make -C paper
```

## License
MIT License — see `LICENSE`.
