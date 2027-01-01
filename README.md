# DataPlaneGhost: event-driven versus periodic control-/data-plane consistency checking

Code, fault-injection harnesses, analysis scripts and raw data for the paper
*DataPlaneGhost: Event-Driven Versus Periodic Control-/Data-Plane Consistency
Checking in EVPN/VXLAN Fabrics* (G. De Leon, J. M. R. Peddabavi, L. Nieto).

> **Notice:** results published in earlier versions of this repository were not
> measured as described. They are withdrawn; please do not cite them. Everything
> here was re-implemented and re-measured, and the limits of the evidence are
> stated in the paper.

A per-leaf daemon compares each VTEP's forwarding state (Linux kernel tables or
SONiC `ASIC_DB`) with what its own BGP speaker (`bgpd` Loc-RIB) says it should
be. The experiments measure it against snapshot polling at 1, 2 and 10 s and
SONiC's `route_check.py`, on a Containerlab EVPN/VXLAN Clos.

## Layout

| Path | Contents |
|---|---|
| `src/daemon/` | the checker: `python -m src.daemon` |
| `benchmarks/v5/` | harnesses: faults, B3 replay, short-lived faults, churn, flap, convergence, scale; pollers |
| `benchmarks/sai_wrapper/` | `LD_PRELOAD` SAI failure injector (inert unless armed) |
| `topologies/` | Containerlab topology and node configs |
| `scripts/` | campaign runner, analysis, number and figure generators, studies |
| `tests/` | unit tests (`pytest tests`; the netns tests need root) |
| `results/v6/` | raw data of the paper's campaign (one `.tar.xz` per experiment), with generated summaries in `results/v6/summary/` |
| `results/v6/churn_prefix.tar.xz` | first churn run, made before the confirm-read fix (kept for comparison) |
| `results/v6/first_observation.tar.xz` | snapshot of the first observed SONiC route loss |
| `results/netlink_probe.json`, `results/stale_fdb_*` | side studies used by the paper |

The result macros used in the paper are generated from these raw files by
`scripts/macros_v6.py`. Unpack the archives before running the analysis:

```sh
for f in results/v6/*.tar.xz; do tar -xJf "$f" -C results/v6; done
```

## Checker

* **Expected state** comes only from the leaf's `bgpd` (vty reads of the EVPN
  and IPv4 Loc-RIB; VRF/VNI facts from `zebra` at start). BMP messages only
  trigger re-reads.
* **Observed state**: RTNETLINK inside the leaf netns (FRR) or `ASIC_DB`
  (SONiC-vs, `syncd` synchronous), cached and updated from notifications, with a
  full re-dump every 30 s and after events that remove entries silently.
* **Decision**: alert when the observed value is not among the values expected
  in the last W = 1 s for D = 0.5 s; liveness bound T = 3 s for entries that stay
  missing while the route flaps.
* `--mode full` is the earlier design that re-reads everything.

## Reproduce

Linux, root, Docker, Containerlab 0.83, Python 3.12+, and the images
`quay.io/frrouting/frr:10.7.1`, `docker-sonic-vs:pinned` (ours: SONiC 202611
build 1291244) and `dpg-host:local`.

```sh
docker build -t dpg-host:local docker/dpg-host
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
make -C benchmarks/sai_wrapper
bash scripts/fabric.sh up                 # 4 spines, 4 FRR + 4 SONiC-vs leaves, 8 hosts
.venv/bin/python -m pytest tests -q

# the paper's campaign (about a day on an i7-7700T); redeploys before each step
nohup bash scripts/run_campaign.sh faults b3 transient churn flap bmp convergence scale \
      > runtime/campaign.log 2>&1 &
.venv/bin/python scripts/boot_study.py --help     # cold-boot route loss
.venv/bin/python scripts/netlink_probe.py --help  # which removals Netlink announces

# analysis
.venv/bin/python scripts/analyze_v6.py --results results/v6
.venv/bin/python scripts/analyze_transient.py --run results/v6/transient
.venv/bin/python scripts/sensitivity.py --results results/v6     # W/D/T replay
.venv/bin/python scripts/macros_v6.py --out results_macros.tex   # numbers used by the paper
.venv/bin/python scripts/figures_v6.py --results results/v6
```

## Known limits

Tenant routes with ECMP over several VTEPs are not supported. A non-BGP route
for a prefix BGP does not know is ignored unless it uses an L3VNI interface.
SONiC neighbor entries are not checked. Wrong BGP decisions are taken as truth.
SONiC-vs has no switching ASIC. See the paper's Limitations section.
