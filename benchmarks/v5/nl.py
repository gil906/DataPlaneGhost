"""Raw RTNETLINK IPv4 route-event listener inside a leaf netns (measurement only)."""
from __future__ import annotations

import socket
import struct

from src.daemon.kernel import netns

RTM_NEWROUTE, RTM_DELROUTE = 24, 25
RTMGRP_IPV4_ROUTE = 0x40


class RouteEvents:
    def __init__(self, pid: int) -> None:
        with netns(pid):
            self.sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
            self.sock.bind((0, RTMGRP_IPV4_ROUTE))
        self.sock.setblocking(False)

    def fileno(self) -> int:
        return self.sock.fileno()

    def read(self) -> list:
        """Return [("add"|"del", "a.b.c.d/len", table), ...] for all queued messages."""
        out = []
        while True:
            try:
                data = self.sock.recv(1 << 16)
            except BlockingIOError:
                return out
            pos = 0
            while pos + 16 <= len(data):
                length, mtype = struct.unpack_from("=IH", data, pos)
                if length < 16:
                    break
                if mtype in (RTM_NEWROUTE, RTM_DELROUTE):
                    family, dst_len, _s, _tos, table = struct.unpack_from("=BBBBB", data, pos + 16)
                    attr, dst = pos + 16 + 12, "0.0.0.0"
                    while attr + 4 <= pos + length:
                        alen, atype = struct.unpack_from("=HH", data, attr)
                        if alen < 4:
                            break
                        if atype == 1:
                            dst = socket.inet_ntoa(data[attr + 4:attr + 8])
                        elif atype == 15:
                            table = struct.unpack_from("=I", data, attr + 4)[0]
                        attr += (alen + 3) & ~3
                    if family == socket.AF_INET:
                        out.append(("add" if mtype == RTM_NEWROUTE else "del", f"{dst}/{dst_len}", table))
                pos += (length + 3) & ~3
