#!/bin/bash
set -e

# Containerlab's sonic-vs kind launches /usr/local/bin/supervisord automatically during PostDeploy.
# Wait for redis, orchagent, zebra, bgpd, fpmsyncd, and Vrf_T1 to come up cleanly.
for i in $(seq 1 90); do
    if supervisorctl status bgpd 2>/dev/null | grep -q RUNNING && \
       supervisorctl status orchagent 2>/dev/null | grep -q RUNNING && \
       supervisorctl status fpmsyncd 2>/dev/null | grep -q RUNNING && \
       ip link show Vrf_T1 >/dev/null 2>&1 && \
       vtysh -c 'show version' >/dev/null 2>&1; then
        break
    fi
    sleep 1
done

# Ensure Redis ASIC_DB keyspace notifications include Kgh$ (AKE is a strict superset keeping SONiC SubscriberStateTable healthy)
redis-cli -n 1 CONFIG SET notify-keyspace-events AKE >/dev/null 2>&1 || true

# Apply FRR BGP/EVPN/BMP configuration cleanly
sleep 2
sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.default.rp_filter=0 >/dev/null 2>&1 || true
vtysh -f /etc/sonic/dpg-frr.conf
vtysh -c "write memory" >/dev/null 2>&1 || true
