#!/bin/sh
set -e
sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.default.rp_filter=0 >/dev/null 2>&1 || true
ip link set dev eth1 mtu 9000 up
sysctl -w net.ipv4.conf.eth1.rp_filter=0 >/dev/null 2>&1 || true
ip link set dev eth2 mtu 9000 up
sysctl -w net.ipv4.conf.eth2.rp_filter=0 >/dev/null 2>&1 || true
ip link set dev eth3 mtu 9000 up
sysctl -w net.ipv4.conf.eth3.rp_filter=0 >/dev/null 2>&1 || true
ip link set dev eth4 mtu 9000 up
sysctl -w net.ipv4.conf.eth4.rp_filter=0 >/dev/null 2>&1 || true
ip link set dev eth5 mtu 9000 up
sysctl -w net.ipv4.conf.eth5.rp_filter=0 >/dev/null 2>&1 || true
ip link set dev eth6 mtu 9000 up
sysctl -w net.ipv4.conf.eth6.rp_filter=0 >/dev/null 2>&1 || true
ip link set dev eth7 mtu 9000 up
sysctl -w net.ipv4.conf.eth7.rp_filter=0 >/dev/null 2>&1 || true
ip link set dev eth8 mtu 9000 up
sysctl -w net.ipv4.conf.eth8.rp_filter=0 >/dev/null 2>&1 || true
ip link set dev eth9 mtu 9000 up
sysctl -w net.ipv4.conf.eth9.rp_filter=0 >/dev/null 2>&1 || true
ip link set dev eth10 mtu 9000 up
sysctl -w net.ipv4.conf.eth10.rp_filter=0 >/dev/null 2>&1 || true
ip link set dev eth11 mtu 9000 up
sysctl -w net.ipv4.conf.eth11.rp_filter=0 >/dev/null 2>&1 || true
ip link set dev eth12 mtu 9000 up
sysctl -w net.ipv4.conf.eth12.rp_filter=0 >/dev/null 2>&1 || true
for i in $(seq 1 20); do vtysh -c 'show version' >/dev/null 2>&1 && break; sleep 0.5; done
vtysh -b >/dev/null 2>&1 || true
