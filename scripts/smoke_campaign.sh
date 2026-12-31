#!/bin/bash
# Short end-to-end run of every campaign step into /tmp, to catch harness bugs early.
set -u
cd "$(dirname "$0")/.."
export DPG_MAX_LOAD=100
PY=.venv/bin/python
S=/tmp/dpg_v6smoke
rm -rf $S && mkdir -p $S
step() { echo "== $1 $(date -u +%T)"; shift; "$@" > $S/step.log 2>&1 || { echo "FAILED"; tail -15 $S/step.log; }; cp $S/step.log $S/$(echo $LAST).log 2>/dev/null; }
run() { LAST=$1; step "$@"; }
run redeploy $PY scripts/redeploy.py --label smoke
run faults timeout 1200 $PY -m benchmarks.v5.run_faults --out $S/faults --trials 1 --seed 5 --daemon-arg=--trace --classes frr_blackhole,frr_stall_move,sonic_sai_nhg
run transient timeout 900 $PY -m benchmarks.v5.run_transient --out $S/transient --trials 1 --durations 1.0 --seed 5
run churn timeout 900 $PY -m benchmarks.v5.run_churn --out $S/churn --events 40 --seed 5
run flap timeout 900 $PY -m benchmarks.v5.run_flap --out $S/flap --trials 1 --periods 0.4 --seed 5
run convergence timeout 1200 $PY -m benchmarks.v5.run_convergence --out $S/convergence --blocks 1 --events 3 --idle 30
run scale timeout 1500 $PY -m benchmarks.v5.run_scale --out $S/scale --sizes 0 --reps 1 --faults 1 --idle 30
run analyze timeout 300 $PY scripts/analyze_v6.py --results $S
run analyze_t timeout 300 $PY scripts/analyze_transient.py --run $S/transient
run figures timeout 300 $PY scripts/figures_v6.py --results $S
echo "== smoke finished $(date -u +%T)"
