#!/usr/bin/env python3
"""Capture a raw BMP stream inside a leaf netns: bmp_capture.py PID SECONDS OUT"""
import os
import socket
import sys
import time

pid, seconds, out = int(sys.argv[1]), float(sys.argv[2]), sys.argv[3]
own = os.open("/proc/self/ns/net", os.O_RDONLY)
os.setns(os.open(f"/proc/{pid}/ns/net", os.O_RDONLY), os.CLONE_NEWNET)
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 11019))
srv.listen(1)
os.setns(own, os.CLONE_NEWNET)
srv.settimeout(seconds)
t0 = time.time()
conn, _ = srv.accept()
conn.settimeout(0.5)
with open(out, "wb") as f:
    while time.time() - t0 < seconds:
        try:
            data = conn.recv(65536)
        except socket.timeout:
            continue
        if not data:
            break
        f.write(data)
        f.flush()
