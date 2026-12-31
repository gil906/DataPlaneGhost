#!/bin/bash
# Run the v6 measurement campaign. Each campaign starts from a freshly deployed,
# verified fabric. Steps already marked done in runtime/campaign.done are skipped.
#   nohup bash scripts/run_campaign.sh [step ...] > runtime/campaign.log 2>&1 &
set -u
cd "$(dirname "$0")/.."
export DPG_MAX_LOAD=${DPG_MAX_LOAD:-10}
PY=.venv/bin/python
R=results/v6
mkdir -p "$R" runtime
touch runtime/campaign.done
STEPS=${*:-faults b3 transient churn flap convergence bmp scale}

run() {
  case $1 in
    faults) $PY -m benchmarks.v5.run_faults --out $R/faults --trials 20 --seed 1 --daemon-arg=--trace ;;
    b3) $PY -m benchmarks.v5.run_b3 --out $R/b3 --trials 20 --seed 2 --daemon-arg=--trace ;;
    transient) $PY -m benchmarks.v5.run_transient --out $R/transient --trials 20 --seed 1 --daemon-mode incremental ;;
    churn) $PY -m benchmarks.v5.run_churn --out $R/churn --events 6000 --seed 3 ;;
    flap) $PY -m benchmarks.v5.run_flap --out $R/flap --trials 30 --periods 0.4,1.0,3.0 --seed 5 ;;
    convergence) $PY -m benchmarks.v5.run_convergence --out $R/convergence --blocks 12 --events 20 --idle 60 ;;
    bmp) $PY scripts/bmp_reliability.py --cycles 20 --out $R/bmp_reliability.json ;;
    scale) $PY -m benchmarks.v5.run_scale --out $R/scale --sizes 0,2000,5000 --reps 3 --faults 5 ;;
    *) echo "unknown step $1"; return 2 ;;
  esac
}

for step in $STEPS; do
  grep -qx "$step" runtime/campaign.done && { echo "== $step already done"; continue; }
  echo "== $step: redeploy $(date -u +%FT%TZ) load=$(cut -d' ' -f1 /proc/loadavg)"
  $PY scripts/redeploy.py --label "$step" || { echo "== $step: fabric not consistent, stopping"; exit 1; }
  # transient is resumable; every other step starts from an empty directory
  [ "$step" != transient ] && [ -e "$R/$step" ] && mv "$R/$step" "$R/$step.partial.$(date +%s)"
  echo "== $step: start $(date -u +%FT%TZ)"
  if run "$step" >> "runtime/$step.log" 2>&1; then
    echo "$step" >> runtime/campaign.done
    echo "== $step: done $(date -u +%FT%TZ)"
  else
    echo "== $step: FAILED rc=$? $(date -u +%FT%TZ)"
  fi
done
echo "== campaign finished $(date -u +%FT%TZ)"
