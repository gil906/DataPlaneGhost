#!/usr/bin/env python3
"""Preload the SAI fault wrapper into syncd on every SONiC leaf (inert until configured).

Generates sonic_common/supervisord_sai.conf and points the topology at it.
The wrapper passes every call through unless /var/run/dpg_sai_fault.cfg exists.
"""
import re
from pathlib import Path

TOPO = Path(__file__).resolve().parent.parent / "topologies"
src = (TOPO / "configs/sonic_common/supervisord.conf").read_text()
block = "[program:syncd]\ncommand=/usr/bin/syncd_start.sh\n"
assert block in src, "syncd program block not found"
env = 'environment=LD_PRELOAD="/opt/sai_wrapper/libsai_fault.so",DPG_SAI_FAULT_CFG="/var/run/dpg_sai_fault.cfg"\n'
(TOPO / "configs/sonic_common/supervisord_sai.conf").write_text(src.replace(block, block + env, 1))

topo = TOPO / "het_clos.clab.yml"
text = topo.read_text()
if "sai_wrapper" not in text:
    text = re.sub(
        r"(\n(\s+)- )configs/sonic_common/supervisord\.conf:(\S+)",
        r"\1configs/sonic_common/supervisord_sai.conf:\3\1../benchmarks/sai_wrapper:/opt/sai_wrapper:ro",
        text)
    topo.write_text(text)
print("SONiC nodes with wrapper:", text.count("/opt/sai_wrapper:ro"))
