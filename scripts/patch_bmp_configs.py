#!/usr/bin/env python3
"""Point every leaf's BMP client at the in-netns sidecar listener (idempotent).

    bmp targets dpg
      bmp connect 127.0.0.1 port 11019 min-retry 500 max-retry 2000
      bmp monitor ipv4 unicast post-policy
      bmp monitor l2vpn evpn post-policy
      bmp monitor l2vpn evpn loc-rib

The daemon uses these messages only as change triggers.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent / "topologies" / "configs"
BLOCK = (" bmp targets dpg\n"
         "  bmp connect 127.0.0.1 port 11019 min-retry 500 max-retry 2000\n"
         "  bmp monitor ipv4 unicast post-policy\n"
         "  bmp monitor l2vpn evpn post-policy\n"
         "  bmp monitor l2vpn evpn loc-rib\n"
         " exit\n")

for conf in sorted(ROOT.glob("*/leaf-*/*.conf")):
    text = conf.read_text()
    if "bmp targets" not in text:
        continue
    new = re.sub(r" bmp targets dpg\n.*?\n exit\n", BLOCK, text, flags=re.S)
    if new != text:
        conf.write_text(new)
        print("patched", conf.relative_to(ROOT))
