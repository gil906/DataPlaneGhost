#!/bin/sh
set -e
sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.default.rp_filter=0 >/dev/null 2>&1 || true
sysctl -w net.ipv4.tcp_l3mdev_accept=1 >/dev/null 2>&1 || true
sysctl -w net.ipv4.udp_l3mdev_accept=1 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.all.arp_ignore=1 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.all.arp_announce=2 >/dev/null 2>&1 || true
ip addr replace 10.255.0.20/32 dev lo
ip link set dev eth1 mtu 9000 up
ip addr replace 10.0.1.19/31 dev eth1
sysctl -w net.ipv4.conf.eth1.rp_filter=0 >/dev/null || true
ip link set dev eth2 mtu 9000 up
ip addr replace 10.0.2.19/31 dev eth2
sysctl -w net.ipv4.conf.eth2.rp_filter=0 >/dev/null || true
ip link set dev eth3 mtu 9000 up
ip addr replace 10.0.3.19/31 dev eth3
sysctl -w net.ipv4.conf.eth3.rp_filter=0 >/dev/null || true
ip link set dev eth4 mtu 9000 up
ip addr replace 10.0.4.19/31 dev eth4
sysctl -w net.ipv4.conf.eth4.rp_filter=0 >/dev/null || true
# Tenant 1: Vrf_T1 (L2VNI 1001, L3VNI 5001)
ip link show Vrf_T1 >/dev/null 2>&1 || ip link add Vrf_T1 type vrf table 1001
ip link set dev Vrf_T1 up
ip route replace unreachable default table 1001 metric 4278198272 || true
ip link show br4001 >/dev/null 2>&1 || ip link add br4001 type bridge stp_state 0
ip link set dev br4001 address 02:d0:00:0a:01:ff master Vrf_T1 mtu 1500 up
ip link show vxlan5001 >/dev/null 2>&1 || ip link add vxlan5001 type vxlan id 5001 dstport 4789 local 10.255.0.20 nolearning
ip link set dev vxlan5001 master br4001 mtu 1500 up
bridge link set dev vxlan5001 neigh_suppress on learning off || true
ip link show br101 >/dev/null 2>&1 || ip link add br101 type bridge stp_state 0
ip link set dev br101 address 02:d0:00:0a:01:01 master Vrf_T1 mtu 1500 up
ip addr replace 10.101.0.10/24 dev br101
ip link show vxlan1001 >/dev/null 2>&1 || ip link add vxlan1001 type vxlan id 1001 dstport 4789 local 10.255.0.20 nolearning
ip link set dev vxlan1001 master br101 mtu 1500 up
bridge link set dev vxlan1001 neigh_suppress on learning off || true
sysctl -w net.ipv4.conf.br101.rp_filter=0 >/dev/null || true
sysctl -w net.ipv4.conf.br4001.rp_filter=0 >/dev/null || true
ip link show dum_t1 >/dev/null 2>&1 || ip link add dum_t1 type dummy
ip link set dev dum_t1 master Vrf_T1 up
ip addr replace 10.201.10.1/24 dev dum_t1
# Tenant 2: Vrf_T2 (L2VNI 1002, L3VNI 5002)
ip link show Vrf_T2 >/dev/null 2>&1 || ip link add Vrf_T2 type vrf table 1002
ip link set dev Vrf_T2 up
ip route replace unreachable default table 1002 metric 4278198272 || true
ip link show br4002 >/dev/null 2>&1 || ip link add br4002 type bridge stp_state 0
ip link set dev br4002 address 02:d0:00:0a:02:ff master Vrf_T2 mtu 1500 up
ip link show vxlan5002 >/dev/null 2>&1 || ip link add vxlan5002 type vxlan id 5002 dstport 4789 local 10.255.0.20 nolearning
ip link set dev vxlan5002 master br4002 mtu 1500 up
bridge link set dev vxlan5002 neigh_suppress on learning off || true
ip link show br102 >/dev/null 2>&1 || ip link add br102 type bridge stp_state 0
ip link set dev br102 address 02:d0:00:0a:02:01 master Vrf_T2 mtu 1500 up
ip addr replace 10.102.0.10/24 dev br102
ip link show vxlan1002 >/dev/null 2>&1 || ip link add vxlan1002 type vxlan id 1002 dstport 4789 local 10.255.0.20 nolearning
ip link set dev vxlan1002 master br102 mtu 1500 up
bridge link set dev vxlan1002 neigh_suppress on learning off || true
sysctl -w net.ipv4.conf.br102.rp_filter=0 >/dev/null || true
sysctl -w net.ipv4.conf.br4002.rp_filter=0 >/dev/null || true
ip link show dum_t2 >/dev/null 2>&1 || ip link add dum_t2 type dummy
ip link set dev dum_t2 master Vrf_T2 up
ip addr replace 10.202.10.1/24 dev dum_t2
# Tenant 3: Vrf_T3 (L2VNI 1003, L3VNI 5003)
ip link show Vrf_T3 >/dev/null 2>&1 || ip link add Vrf_T3 type vrf table 1003
ip link set dev Vrf_T3 up
ip route replace unreachable default table 1003 metric 4278198272 || true
ip link show br4003 >/dev/null 2>&1 || ip link add br4003 type bridge stp_state 0
ip link set dev br4003 address 02:d0:00:0a:03:ff master Vrf_T3 mtu 1500 up
ip link show vxlan5003 >/dev/null 2>&1 || ip link add vxlan5003 type vxlan id 5003 dstport 4789 local 10.255.0.20 nolearning
ip link set dev vxlan5003 master br4003 mtu 1500 up
bridge link set dev vxlan5003 neigh_suppress on learning off || true
ip link show br103 >/dev/null 2>&1 || ip link add br103 type bridge stp_state 0
ip link set dev br103 address 02:d0:00:0a:03:01 master Vrf_T3 mtu 1500 up
ip addr replace 10.103.0.10/24 dev br103
ip link show vxlan1003 >/dev/null 2>&1 || ip link add vxlan1003 type vxlan id 1003 dstport 4789 local 10.255.0.20 nolearning
ip link set dev vxlan1003 master br103 mtu 1500 up
bridge link set dev vxlan1003 neigh_suppress on learning off || true
sysctl -w net.ipv4.conf.br103.rp_filter=0 >/dev/null || true
sysctl -w net.ipv4.conf.br4003.rp_filter=0 >/dev/null || true
ip link show dum_t3 >/dev/null 2>&1 || ip link add dum_t3 type dummy
ip link set dev dum_t3 master Vrf_T3 up
ip addr replace 10.203.10.1/24 dev dum_t3
# Tenant 4: Vrf_T4 (L2VNI 1004, L3VNI 5004)
ip link show Vrf_T4 >/dev/null 2>&1 || ip link add Vrf_T4 type vrf table 1004
ip link set dev Vrf_T4 up
ip route replace unreachable default table 1004 metric 4278198272 || true
ip link show br4004 >/dev/null 2>&1 || ip link add br4004 type bridge stp_state 0
ip link set dev br4004 address 02:d0:00:0a:04:ff master Vrf_T4 mtu 1500 up
ip link show vxlan5004 >/dev/null 2>&1 || ip link add vxlan5004 type vxlan id 5004 dstport 4789 local 10.255.0.20 nolearning
ip link set dev vxlan5004 master br4004 mtu 1500 up
bridge link set dev vxlan5004 neigh_suppress on learning off || true
ip link show br104 >/dev/null 2>&1 || ip link add br104 type bridge stp_state 0
ip link set dev br104 address 02:d0:00:0a:04:01 master Vrf_T4 mtu 1500 up
ip addr replace 10.104.0.10/24 dev br104
ip link show vxlan1004 >/dev/null 2>&1 || ip link add vxlan1004 type vxlan id 1004 dstport 4789 local 10.255.0.20 nolearning
ip link set dev vxlan1004 master br104 mtu 1500 up
bridge link set dev vxlan1004 neigh_suppress on learning off || true
sysctl -w net.ipv4.conf.br104.rp_filter=0 >/dev/null || true
sysctl -w net.ipv4.conf.br4004.rp_filter=0 >/dev/null || true
ip link show dum_t4 >/dev/null 2>&1 || ip link add dum_t4 type dummy
ip link set dev dum_t4 master Vrf_T4 up
ip addr replace 10.204.10.1/24 dev dum_t4
for i in $(seq 1 30); do vtysh -c 'show bgp summary' >/dev/null 2>&1 && break; sleep 0.5; done
vtysh -b >/dev/null 2>&1 || true
