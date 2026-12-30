#!/usr/bin/env python3
"""What does FRR 10.7.1 BMP actually deliver for L2VPN EVPN? (why BMP is only a trigger)

For two monitor configurations on one FRR leaf, capture the raw BMP stream in the
leaf netns and record (a) which EVPN routes appear in the initial dump and (b)
whether each of N remote advertise/withdraw cycles produced Loc-RIB / post-policy
announce and withdraw messages.  Ground truth: the leaf kernel FIB.  A message
that fails to parse is counted, and the run records whether the capture thread
was still alive at the end, so a harness failure cannot pass as a lost message.
Run only while the verifier daemon is NOT running (same TCP port).

    python scripts/bmp_reliability.py --cycles 20 --out results/bmp_reliability.json
"""
import argparse
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from src.daemon.bmp import PEER_LOC_RIB, RouteDelta, parse_message  # noqa: E402

LEAF, ORIGIN, ASN = "clab-dpg5-leaf-frr1", "clab-dpg5-leaf-frr2", 65101


def vtysh(c, *cmds):
    args = ["docker", "exec", c, "vtysh"]
    for x in cmds:
        args += ["-c", x]
    return subprocess.run(args, capture_output=True, text=True).stdout


def listener(pid):
    own = os.open("/proc/self/ns/net", os.O_RDONLY)
    os.setns(os.open(f"/proc/{pid}/ns/net", os.O_RDONLY), os.CLONE_NEWNET)
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 11019))
    srv.listen(1)
    os.setns(own, os.CLONE_NEWNET)
    return srv


class Capture(threading.Thread):
    def __init__(self, srv):
        super().__init__(daemon=True)
        self.srv, self.events, self.stop_flag, self.connected = srv, [], False, None
        self.parse_errors, self.messages, self.failure = 0, 0, None

    def run(self):
        try:
            self.srv.settimeout(30)
            conn, _ = self.srv.accept()
            self.connected = time.monotonic()
            conn.settimeout(0.2)
            buf = bytearray()
            while not self.stop_flag:
                try:
                    data = conn.recv(1 << 16)
                except socket.timeout:
                    continue
                if not data:
                    self.failure = "session closed by bgpd"
                    break
                buf += data
                while len(buf) >= 6:
                    _v, length, mtype = struct.unpack_from("!BIB", buf, 0)
                    if len(buf) < length:
                        break
                    body = bytes(buf[6:length])
                    del buf[:length]
                    now = time.monotonic()
                    self.messages += 1
                    try:
                        self.events += [(now, e) for e in parse_message(mtype, body) if isinstance(e, RouteDelta)]
                    except Exception:
                        self.parse_errors += 1
            conn.close()
        except Exception as exc:
            self.failure = repr(exc)


def view(e):
    return "loc_rib" if e.peer_type == PEER_LOC_RIB else ("post_policy" if e.post_policy else "pre_policy")


def trial(cycles, monitors, pid):
    cur = vtysh(LEAF, "show run")
    cmds = ["conf t", f"router bgp {ASN}", "bmp targets dpg"]
    for line in ("bmp monitor l2vpn evpn loc-rib", "bmp monitor l2vpn evpn post-policy",
                 "bmp monitor l2vpn evpn pre-policy"):
        if line in cur:
            cmds.append(f"no {line}")
    cmds += [f"bmp monitor l2vpn evpn {m}" for m in monitors]
    vtysh(LEAF, *cmds)
    srv = listener(pid)
    cap = Capture(srv)
    cap.start()
    while cap.connected is None and cap.is_alive():
        time.sleep(0.1)
    if cap.connected is None:
        raise RuntimeError(f"no BMP session: {cap.failure}")
    time.sleep(10)
    initial = {}
    for _t, e in list(cap.events):
        if e.evpn is not None:
            initial[view(e)] = initial.get(view(e), 0) + 1
    ipv4_initial = sum(1 for _t, e in list(cap.events) if e.prefix)
    rows = []
    for i in range(cycles):
        prefix = f"10.202.{210 + i}.0"
        row = {"cycle": i}
        for op, cmd, want in (("advertise", f"ip route {prefix}/24 10.102.0.12 vrf Vrf_T2", True),
                              ("withdraw", f"no ip route {prefix}/24 10.102.0.12 vrf Vrf_T2", False)):
            start = time.monotonic()
            vtysh(ORIGIN, "conf t", cmd)
            time.sleep(3)
            fib = subprocess.run(["docker", "exec", LEAF, "ip", "route", "show", "vrf", "Vrf_T2", f"{prefix}/24"],
                                 capture_output=True, text=True).stdout.strip()
            row[f"{op}_kernel_ok"] = bool(fib) == want
            seen = {view(e) for t, e in list(cap.events) if t >= start and e.evpn is not None
                    and e.evpn.ip == prefix and e.withdraw == (not want)}
            for v in ("loc_rib", "post_policy"):
                row[f"{op}_{v}"] = v in seen
        rows.append(row)
        print(monitors, row, flush=True)
    alive = cap.is_alive() and cap.failure is None
    cap.stop_flag = True
    cap.join(timeout=5)
    srv.close()
    totals = {k: sum(r[k] for r in rows) for k in rows[0] if k != "cycle"} if rows else {}
    return {"monitors": monitors, "initial_dump_evpn_nlri": initial, "initial_dump_ipv4_nlri": ipv4_initial,
            "cycles": cycles, "delivered": totals, "capture_alive": alive, "capture_failure": cap.failure,
            "bmp_messages": cap.messages, "parse_errors": cap.parse_errors, "per_cycle": rows}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cycles", type=int, default=20)
    ap.add_argument("--out", default="results/bmp_reliability.json")
    args = ap.parse_args()
    pid = subprocess.run(["docker", "inspect", "-f", "{{.State.Pid}}", LEAF], capture_output=True,
                         text=True).stdout.strip()
    try:
        result = {"leaf": LEAF, "origin": ORIGIN, "frr": vtysh(LEAF, "show version").splitlines()[:1],
                  "runs": [trial(args.cycles, m, pid) for m in (["loc-rib"], ["loc-rib", "post-policy"])]}
    finally:  # restore the lab's configuration
        vtysh(LEAF, "conf t", f"router bgp {ASN}", "bmp targets dpg", "bmp monitor l2vpn evpn post-policy",
              "bmp monitor l2vpn evpn loc-rib")
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(result, indent=1))
    for r in result["runs"]:
        print(r["monitors"], "initial", r["initial_dump_evpn_nlri"], "delivered", r["delivered"],
              "alive", r["capture_alive"], "parse_errors", r["parse_errors"])


if __name__ == "__main__":
    main()
