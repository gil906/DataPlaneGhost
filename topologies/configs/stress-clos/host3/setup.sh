#!/bin/bash
set -e
ip link set dev eth1 mtu 1500 up
sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.default.rp_filter=0 >/dev/null 2>&1 || true
ip link show Vrf_T1 >/dev/null 2>&1 || ip link add Vrf_T1 type vrf table 1001
ip link set dev Vrf_T1 up
ip link show eth1.101 >/dev/null 2>&1 || ip link add link eth1 name eth1.101 type vlan id 101
ip link set dev eth1.101 address 02:d0:10:03:01:01 master Vrf_T1 up
ip addr replace 10.101.0.13/24 dev eth1.101
ip link show lo_t1 >/dev/null 2>&1 || ip link add lo_t1 type dummy
ip link set dev lo_t1 master Vrf_T1 up
ip addr replace 10.201.3.1/24 dev lo_t1
ip route replace default via 10.101.0.3 dev eth1.101 table 1001
ip link show Vrf_T2 >/dev/null 2>&1 || ip link add Vrf_T2 type vrf table 1002
ip link set dev Vrf_T2 up
ip link show eth1.102 >/dev/null 2>&1 || ip link add link eth1 name eth1.102 type vlan id 102
ip link set dev eth1.102 address 02:d0:10:03:02:01 master Vrf_T2 up
ip addr replace 10.102.0.13/24 dev eth1.102
ip link show lo_t2 >/dev/null 2>&1 || ip link add lo_t2 type dummy
ip link set dev lo_t2 master Vrf_T2 up
ip addr replace 10.202.3.1/24 dev lo_t2
ip route replace default via 10.102.0.3 dev eth1.102 table 1002
ip link show Vrf_T3 >/dev/null 2>&1 || ip link add Vrf_T3 type vrf table 1003
ip link set dev Vrf_T3 up
ip link show eth1.103 >/dev/null 2>&1 || ip link add link eth1 name eth1.103 type vlan id 103
ip link set dev eth1.103 address 02:d0:10:03:03:01 master Vrf_T3 up
ip addr replace 10.103.0.13/24 dev eth1.103
ip link show lo_t3 >/dev/null 2>&1 || ip link add lo_t3 type dummy
ip link set dev lo_t3 master Vrf_T3 up
ip addr replace 10.203.3.1/24 dev lo_t3
ip route replace default via 10.103.0.3 dev eth1.103 table 1003
ip link show Vrf_T4 >/dev/null 2>&1 || ip link add Vrf_T4 type vrf table 1004
ip link set dev Vrf_T4 up
ip link show eth1.104 >/dev/null 2>&1 || ip link add link eth1 name eth1.104 type vlan id 104
ip link set dev eth1.104 address 02:d0:10:03:04:01 master Vrf_T4 up
ip addr replace 10.104.0.13/24 dev eth1.104
ip link show lo_t4 >/dev/null 2>&1 || ip link add lo_t4 type dummy
ip link set dev lo_t4 master Vrf_T4 up
ip addr replace 10.204.3.1/24 dev lo_t4
ip route replace default via 10.104.0.3 dev eth1.104 table 1004
