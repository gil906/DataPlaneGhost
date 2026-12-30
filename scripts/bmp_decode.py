#!/usr/bin/env python3
"""Decode a captured BMP stream and print messages mentioning a needle (IP or MAC)."""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from src.daemon.bmp import parse_message  # noqa: E402

data = Path(sys.argv[1]).read_bytes()
needle = sys.argv[2]
pos, n, errs = 0, 0, 0
while pos + 6 <= len(data):
    _v, length, mtype = struct.unpack_from("!BIB", data, pos)
    body = data[pos + 6:pos + length]
    pos += length
    n += 1
    try:
        events = list(parse_message(mtype, body))
    except Exception as exc:
        errs += 1
        print("parse error", n, repr(exc), body[:80].hex())
        continue
    for e in events:
        key = getattr(e, "evpn", None)
        if key and needle in (key.ip, key.mac):
            print(n, "peer_type", e.peer_type, "post", e.post_policy, e.peer_addr, "WD" if e.withdraw else "UP",
                  key.rtype, key.rd, key.ip, e.attrs and (e.attrs.next_hop, e.attrs.vnis))
print("messages", n, "errors", errs, "trailing", len(data) - pos)
