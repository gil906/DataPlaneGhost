#!/usr/bin/env python3
"""Do the leftover remote FDB entries change where unicast frames go?

Same state as repro_stale_fdb.py move_local: a MAC seen behind leaf 2 moves to
leaf 4 and then disappears. It reappears silently behind leaf 3 (it sends
nothing, so BGP has no Type-2 route for it) and a host behind leaf 4 sends
unicast frames to it. Each repetition counts delivery with the leftover entry
in place and again after deleting it.

  move_local       local MAC entry deleted by command, as in the churn harness
  move_local_aged  local MAC entry expires by bridge ageing (30 s for the test)
  remote_only      control: MAC removed while still remote

    python scripts/stale_fdb_traffic.py --reps 10
"""
import argparse
import json
import os
import socket
import struct
import sys
import time
from contextlib import contextmanager
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from benchmarks.v5.lab import dexec, host, leaf, nsip, pid  # noqa: E402
from scripts.repro_stale_fdb import add, observe, remove  # noqa: E402

OBS, REMOTE, SILENT, T = 4, 2, 3, 1
ETHERTYPE = 0x88B5  # IEEE local experimental
FRAMES = 20
AGEING_CS = 3000  # hosts ping every 20 s, so their own entries survive
SCENARIOS = ("move_local", "move_local_aged", "remote_only")


@contextmanager
def packet_socket(container: str, iface: str | None = None):
    """AF_PACKET socket created inside the container's network namespace."""
    home = os.open("/proc/self/ns/net", os.O_RDONLY)
    target = os.open(f"/proc/{pid(container)}/ns/net", os.O_RDONLY)
    try:
        os.setns(target, os.CLONE_NEWNET)
        try:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
            if iface:
                s.bind((iface, 0))
        finally:
            os.setns(home, os.CLONE_NEWNET)
    finally:
        os.close(home)
        os.close(target)
    try:
        yield s
    finally:
        s.close()


def drain(s: socket.socket) -> list:
    s.setblocking(False)
    out = []
    while True:
        try:
            out.append(s.recvfrom(65535))
        except BlockingIOError:
            return out


def send_and_count(mac: str, tag: bytes) -> dict:
    """Send FRAMES unicast frames from host OBS to mac; return delivery and outer VTEPs."""
    dst = bytes.fromhex(mac.replace(":", ""))
    with packet_socket(host(SILENT), "rp0") as rx, packet_socket(leaf(OBS)) as wire, \
            packet_socket(host(OBS), f"eth1.10{T}") as tx:
        src = tx.getsockname()[4]
        drain(rx)
        drain(wire)
        for i in range(FRAMES):
            tx.send(dst + src + struct.pack("!H", ETHERTYPE) + tag + bytes([i]) + bytes(40))
            time.sleep(0.05)
        time.sleep(1.0)
        got = {f[14 + len(tag)] for f, addr in drain(rx)
               if addr[2] != socket.PACKET_OUTGOING and f[12:14] == struct.pack("!H", ETHERTYPE)
               and f[14:14 + len(tag)] == tag}
        vteps: dict = {}
        for f, addr in drain(wire):
            if addr[2] != socket.PACKET_OUTGOING or f[12:14] != b"\x08\x00":
                continue
            udp = 14 + (f[14] & 0x0F) * 4
            if f[23] != 17 or f[udp + 2:udp + 4] != struct.pack("!H", 4789):
                continue
            inner = f[udp + 16:]
            if inner[:6] != dst or inner[12:14] != struct.pack("!H", ETHERTYPE):
                continue
            outer = socket.inet_ntoa(f[30:34])
            vteps[outer] = vteps.get(outer, 0) + 1
    return {"sent": FRAMES, "delivered": len(got), "outer_vteps": vteps}


def silent_attach(mac: str) -> None:
    dexec(host(SILENT), f"ip link add link eth1.10{T} name rp0 address {mac} type macvlan mode bridge && "
                        f"sysctl -qw net.ipv6.conf.rp0.disable_ipv6=1 && ip link set rp0 up")


def delete_leftover(mac: str) -> None:
    c = leaf(OBS)
    nsip(c, "fdb", "del", mac, "dev", f"vxlan100{T}", "self", tool="bridge", check=False)
    for vlan in ([], ["vlan", "1"]):
        nsip(c, "fdb", "del", mac, "dev", f"vxlan100{T}", "master", *vlan, tool="bridge", check=False)


def ageing_time() -> int:
    info = json.loads(nsip(leaf(OBS), "-j", "-d", "link", "show", f"br10{T}"))
    return info[0]["linkinfo"]["info_data"]["ageing_time"]


def set_ageing(value: int) -> None:
    nsip(leaf(OBS), "link", "set", f"br10{T}", "type", "bridge", "ageing_time", str(value))


def expire_local(mac: str, ip: str) -> dict:
    """Detach the local host and let the bridge age its MAC out."""
    before = ageing_time()
    set_ageing(AGEING_CS)
    try:
        dexec(host(OBS), "ip link del rp0", check=False)
        nsip(leaf(OBS), "neigh", "del", ip, "dev", f"br10{T}", check=False)
        time.sleep(AGEING_CS / 100 + 15)
    finally:
        set_ageing(before)
    left = nsip(leaf(OBS), "fdb", "show", tool="bridge")
    return {"local_entry_expired": not any(mac in l and f"eth5.10{T}" in l for l in left.splitlines())}


def run(scenario: str, rep: int) -> dict:
    n = SCENARIOS.index(scenario)
    mac = f"02:cd:00:00:{rep:02x}:{n + 1:02x}"
    ip = f"10.10{T}.0.{150 + 30 * n + rep}"
    rec = {"scenario": scenario, "rep": rep, "mac": mac}
    tag = bytes.fromhex(mac.replace(":", ""))
    try:
        add(REMOTE, mac, ip)
        time.sleep(6)
        remove(REMOTE, mac, ip)
        if scenario != "remote_only":
            add(OBS, mac, ip)
            time.sleep(6)
            if scenario == "move_local":
                remove(OBS, mac, ip)
            else:
                rec.update(expire_local(mac, ip))
        time.sleep(10)
        silent_attach(mac)
        time.sleep(3)
        rec["before"] = observe(mac)
        rec["silent_local_fdb"] = [l for l in nsip(leaf(SILENT), "fdb", "show", tool="bridge").splitlines()
                                   if mac in l]
        rec["as_left"] = send_and_count(mac, tag + b"A")
        delete_leftover(mac)
        time.sleep(1)
        rec["after_delete_state"] = observe(mac)
        rec["after_delete"] = send_and_count(mac, tag + b"B")
    finally:
        dexec(host(SILENT), "ip link del rp0", check=False)
    time.sleep(2)
    return rec


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=10)
    ap.add_argument("--out", default="results/stale_fdb_traffic.json")
    args = ap.parse_args()
    runs = []
    for rep in range(args.reps):
        for scenario in SCENARIOS:
            r = run(scenario, rep)
            runs.append(r)
            print(scenario, rep, "bgp_type2=", r["before"]["bgp_type2_lines"],
                  "leftover=", sum("vxlan" in l for l in r["before"]["fdb"]),
                  "expired=", r.get("local_entry_expired", "-"),
                  "as_left:", r["as_left"]["delivered"], sorted(r["as_left"]["outer_vteps"]),
                  "after_delete:", r["after_delete"]["delivered"], len(r["after_delete"]["outer_vteps"]),
                  flush=True)
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).write_text(json.dumps({"observer": leaf(OBS), "frames": FRAMES, "runs": runs}, indent=1))


if __name__ == "__main__":
    main()
