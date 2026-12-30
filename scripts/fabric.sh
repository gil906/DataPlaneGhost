#!/bin/bash
# Bring the lab fabric up (or tear it down) and keep host MACs alive.
#   fabric.sh up | down | keepalive
set -euo pipefail
cd "$(dirname "$0")/.."
export HOME=${HOME:-/root}
TOPO=topologies/het_clos.clab.yml
LAB=dpg5

keepalive() {
  # Silent hosts age out of the leaf MAC tables (~300 s), withdrawing EVPN type-2
  # routes mid-experiment. Each host pings its four anycast gateways every 20 s.
  for h in $(docker ps --format '{{.Names}}' --filter "name=clab-${LAB}-host"); do
    docker exec -d "$h" sh -c 'echo $$ > /run/dpg-keepalive.pid; while :; do
      for t in 1 2 3 4; do ping -c1 -W1 -I eth1.10$t 10.10$t.0.1 >/dev/null 2>&1; done; sleep 20; done'
  done
}

case "${1:-up}" in
  up)
    [ -f benchmarks/sai_wrapper/libsai_fault.so ] || make -C benchmarks/sai_wrapper
    (cd topologies && containerlab deploy -t "$(basename $TOPO)")
    echo "waiting for EVPN convergence"; sleep 90
    keepalive ;;
  keepalive) keepalive ;;
  down) (cd topologies && containerlab destroy -t "$(basename $TOPO)" --cleanup) ;;
  *) echo "usage: $0 up|down|keepalive" >&2; exit 2 ;;
esac
