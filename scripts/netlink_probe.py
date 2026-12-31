#!/usr/bin/env python3
"""Which forwarding-state removals does Linux announce over rtnetlink?

For each action, in a throwaway network namespace: dump routes and bridge FDB,
run the action while subscribed to link/neighbour/route/nexthop notifications,
dump again, and check whether every entry that disappeared had a matching
RTM_DELROUTE / RTM_DELNEIGH. Needs root. Does not touch any lab.

    python scripts/netlink_probe.py results/netlink_probe.json
"""
from __future__ import annotations

import json
import os
import platform
import socket
import subprocess
import sys
import time
import uuid

from pyroute2 import IPRoute
from pyroute2.netlink.rtnl.marshal import MarshalRtnl

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from src.daemon.kernel import (EVENT_GROUPS, RTM_DELNEIGH, RTM_DELROUTE, fdb_entry, netns,  # noqa: E402
                               route_entry)

SETUP = """
ip link add d0 type dummy && ip link set d0 up && ip addr add 192.0.2.1/24 dev d0
ip link add br0 type bridge && ip link set br0 up
ip link add p1 type dummy && ip link set p1 master br0 up
ip link add p2 type dummy && ip link set p2 master br0 up
ip link add vx type vxlan id 10 local 192.0.2.1 dstport 4789 nolearning && ip link set vx master br0 up
ip nexthop add id 7 via 192.0.2.2 dev d0
ip route add 198.51.100.0/24 nhid 7
ip route add 203.0.113.0/24 via 192.0.2.2 dev d0
bridge fdb add 02:00:00:00:00:01 dev p1 master static
bridge fdb add 02:00:00:00:00:02 dev vx dst 192.0.2.9 self static
"""

ACTIONS = [
    ("nexthop object deleted", "ip nexthop del id 7"),
    ("link set down", "ip link set d0 down"),
    ("bridge FDB entry moved to another port", "bridge fdb replace 02:00:00:00:00:01 dev p2 master static"),
    ("VXLAN FDB destination replaced", "bridge fdb replace 02:00:00:00:00:02 dev vx dst 192.0.2.10 self static"),
    ("route deleted", "ip route del 198.51.100.0/24"),
]


def sh(ns: str, script: str) -> None:
    subprocess.run(["ip", "netns", "exec", ns, "sh", "-ec", script], check=True)


def entries(ipr: IPRoute) -> set:
    routes = {("route",) + route_entry(m)[0] for m in ipr.get_routes(family=socket.AF_INET)
              if route_entry(m)[0][0] == 254}
    fdb = {("fdb",) + fdb_entry(m) for m in ipr.get_neighbours(family=socket.AF_BRIDGE)}
    return routes | fdb


def run(action: str) -> dict:
    ns = f"dpgprobe{uuid.uuid4().hex[:6]}"
    subprocess.run(["ip", "netns", "add", ns], check=True)
    holder = None
    try:
        sh(ns, SETUP)
        holder = subprocess.Popen(["ip", "netns", "exec", ns, "sleep", "30"])
        time.sleep(1.0)
        with netns(holder.pid):
            ipr = IPRoute()
            sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
            sock.bind((0, 0))
            for group in EVENT_GROUPS:
                sock.setsockopt(270, 1, group)
            sock.setblocking(False)
        before = entries(ipr)
        sh(ns, action)
        time.sleep(1.0)
        deleted = set()
        while True:
            try:
                data = sock.recv(1 << 17)
            except BlockingIOError:
                break
            for msg in MarshalRtnl().parse(data):
                if msg["header"]["type"] == RTM_DELROUTE and msg["family"] == socket.AF_INET:
                    deleted.add(("route",) + route_entry(msg)[0])
                elif msg["header"]["type"] == RTM_DELNEIGH and msg["family"] == socket.AF_BRIDGE:
                    deleted.add(("fdb",) + fdb_entry(msg))
        gone = before - entries(ipr)
        ipr.close()
        sock.close()
        return {"removed": sorted(map(repr, gone)), "announced": sorted(map(repr, gone & deleted)),
                "silent": sorted(map(repr, gone - deleted))}
    finally:
        if holder:
            holder.kill()
            holder.wait()
        subprocess.run(["ip", "netns", "del", ns], check=False)


def main() -> None:
    out = {"kernel": platform.release(), "actions": {name: {"command": cmd, **run(cmd)} for name, cmd in ACTIONS}}
    with open(sys.argv[1], "w") as f:
        json.dump(out, f, indent=1)
    for name, r in out["actions"].items():
        print(f"{name:42s} removed={len(r['removed'])} announced={len(r['announced'])} silent={len(r['silent'])}")


if __name__ == "__main__":
    main()
