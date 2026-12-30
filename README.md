# DataPlaneGhost: control-/data-plane consistency checking in EVPN/VXLAN fabrics

> **Notice:** results published in earlier versions of this repository were not
> measured as described. They are withdrawn; please do not cite them. Everything
> here was re-implemented and re-measured, and the limits of the evidence are
> listed in [`RESULTS.md`](RESULTS.md).

A per-leaf sidecar daemon compares each VTEP's forwarding state with what its
BGP speaker says it should be, on a live EVPN/VXLAN Clos (containerlab).
Claimable numbers, their sources and the limits of the evidence are in
`RESULTS.md`; `python scripts/analyze.py` regenerates every summary from the raw
files in `results/`.

## Layout

| Path | Contents |
|---|---|
| `src/daemon/` | the verifier: `python -m src.daemon` |
| `benchmarks/v5/` | fault injection, 10 s poller baseline, churn, flap, convergence, scale, B3 harnesses |
| `benchmarks/sai_wrapper/` | LD_PRELOAD SAI failure injector (inert unless configured) |
| `topologies/` | containerlab topologies and configs (relative paths) |
| `scripts/` | fabric control, analysis, environment capture, BMP, FDB and B3 checks |
| `tests/` | unit tests (`pytest tests`; one test needs root) |
| `results/` | raw per-trial data (JSONL/JSON) and generated summaries |

## Daemon

* **Expected state** comes only from the leaf's own `bgpd`: Loc-RIB read over its
  vty socket (`show bgp l2vpn evpn route detail json`, `show bgp ipv4 unicast json`).
  VRF/VNI facts come from `zebra` at start. BMP messages from the leaf only trigger
  re-reads (see `scripts/bmp_reliability.py` for why BMP deltas are not used as state).
* **Observed state**: RTNETLINK inside the leaf netns (FRR leaves) or `ASIC_DB`
  (SONiC-vs leaves; `syncd` runs in synchronous mode).
* **Keys**: tenant routes (EVPN type-5 and type-2 host routes, composed with router
  MAC and FDB), underlay VTEP ECMP sets, type-2 MAC FDB, type-3 flood entries,
  and (kernel only) router-MAC and ARP-suppression neighbours.
* **Decision**: alert when the observed value is not among the values expected at any
  time in the last W = 1.0 s for D = 0.5 s; liveness rule T = 3 s for entries that
  stay missing while the control plane keeps flapping. Re-read at least every 2 s.
  Alerts: `<out>/<leaf>.<variant>.alerts.jsonl` (with expected, observed, reason).
* Variants: `full`, `no_history` (current expectation only), `no_liveness`.

## Known blind spots

* FRR leaves (`kernel.py`): a route in a tenant VRF is examined only if it is a BGP
  route, leaves through the L3VNI SVI, or is for a prefix BGP expects. A rogue
  static or blackhole route for a prefix BGP does not know is **invisible**.
* FDB: the VXLAN device's `self` entry is read without checking the bridge entry.
  Leftover entries of this kind are reported as orphans; they can drop unicast to a
  silent host (`RESULTS.md`, section 6).
* SONiC leaves: neighbour entries and locally learned MACs are not verified.
* It checks control plane to FIB only: a wrong Loc-RIB is taken as truth.
* No per-layer localisation, no eBPF, no Merkle reconciliation.
* Scalability: every change re-reads the full tables of that leaf.

## Reproduce

Needs Linux, root, Docker, containerlab >= 0.83, Python >= 3.12, and the images
`quay.io/frrouting/frr:10.7.1`, `docker-sonic-vs:pinned` (tag your SONiC-vs build;
ours: 202611 build 1291244, ID in `results/environment.json`) and
`dpg-host:local`. Run from this directory:

```sh
docker build -t dpg-host:local docker/dpg-host
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
make -C benchmarks/sai_wrapper
bash scripts/fabric.sh up                # 4 spines, 4 FRR + 4 SONiC-vs leaves, 8 hosts
.venv/bin/python -m pytest tests -q
.venv/bin/python scripts/record_env.py results/environment.json

# run the verifier by itself
.venv/bin/python -m src.daemon --lab dpg5 --all --out runtime/live

# experiments (one at a time; sizes are the ones behind RESULTS.md)
.venv/bin/python -m benchmarks.v5.run_faults      --out results/faults --trials 20 --seed 1 --daemon-arg=--trace
.venv/bin/python -m benchmarks.v5.run_churn       --out results/churn --events 900 --seed 3
.venv/bin/python scripts/check_churn_alerts.py results/churn results/churn/alert_checks.json
.venv/bin/python scripts/stale_fdb.py cleanup results/churn/cleanup.json   # needed before further trials
.venv/bin/python -m benchmarks.v5.run_convergence --out results/convergence --blocks 10 --events 20 --idle 30
.venv/bin/python -m benchmarks.v5.run_flap        --out results/flap --trials 10 --periods 0.4,1.0,3.0
.venv/bin/python scripts/bmp_reliability.py --cycles 10 --out results/bmp_reliability.json
.venv/bin/python scripts/repro_stale_fdb.py --reps 5 --out results/stale_fdb_repro.json
.venv/bin/python -m benchmarks.v5.run_b3          --out results/b3 --trials 20 --seed 2
.venv/bin/python -m benchmarks.v5.run_scale       --out results/scale --sizes 0,500,2000 --faults 10 --idle 30
# one-off B3 checks (the second shows what the first left behind; redeploy afterwards)
.venv/bin/python scripts/check_b3_blast_radius.py results/b3/blast_radius_check.json
.venv/bin/python scripts/check_b3_residue.py      results/b3/blast_radius_residue.json

.venv/bin/python scripts/analyze.py      # -> results/summary/
bash scripts/fabric.sh down
```

The daemon must not already be running when a harness starts (port 11019).
After an aborted run, redeploy the fabric.
