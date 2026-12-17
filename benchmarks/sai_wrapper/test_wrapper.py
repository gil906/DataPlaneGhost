"""Standalone verification test for libsai_fault.so inside docker-sonic-vs:pinned.

Verifies:
1. LD_PRELOAD intercepts sai_api_query(SAI_API_ROUTE=6) and sai_api_query(SAI_API_FDB=3).
2. Targeted prefix returns genuine SAI_STATUS_TABLE_FULL (-13) on single and bulk creates.
3. Targeted FDB MAC returns genuine SAI_STATUS_INSUFFICIENT_RESOURCES (-4).
4. JSONL CLOCK_MONOTONIC fault log is written cleanly.
5. Removing trigger config restores pass-through to libsaivs.so.0.
"""

import ctypes
import json
import os
import socket

CFG = "/var/run/dpg_sai_fault.cfg"
LOG = "/var/run/dpg_sai_fault.log"


class SaiIpPrefix(ctypes.Structure):
    _fields_ = [
        ("addr_family", ctypes.c_int32),
        ("addr", ctypes.c_uint8 * 16),
        ("mask", ctypes.c_uint8 * 16),
    ]


class SaiRouteEntry(ctypes.Structure):
    _fields_ = [
        ("switch_id", ctypes.c_uint64),
        ("vr_id", ctypes.c_uint64),
        ("destination", SaiIpPrefix),
    ]


class SaiFdbEntry(ctypes.Structure):
    _fields_ = [
        ("switch_id", ctypes.c_uint64),
        ("mac_address", ctypes.c_uint8 * 6),
        ("bv_id", ctypes.c_uint64),
    ]


def make_route(ip_str: str, mask_str: str) -> SaiRouteEntry:
    re = SaiRouteEntry()
    re.switch_id = 0x21000000000000
    re.vr_id = 0x03000000000001
    re.destination.addr_family = 0
    ipb = socket.inet_aton(ip_str)
    mb = socket.inet_aton(mask_str)
    for i in range(4):
        re.destination.addr[i] = ipb[i]
        re.destination.mask[i] = mb[i]
    return re


def main() -> None:
    if os.path.exists(LOG):
        os.remove(LOG)

    proc = ctypes.CDLL(None)
    proc.sai_api_query.argtypes = [ctypes.c_int32, ctypes.POINTER(ctypes.c_void_p)]
    proc.sai_api_query.restype = ctypes.c_int32

    # 1. Query SAI_API_ROUTE (6)
    rtbl = ctypes.c_void_p()
    rc = proc.sai_api_query(6, ctypes.byref(rtbl))
    assert rc == 0 and rtbl.value, f"sai_api_query(SAI_API_ROUTE) failed: {rc}"

    r_ptrs = (ctypes.c_void_p * 8).from_address(rtbl.value)
    create_route = ctypes.CFUNCTYPE(
        ctypes.c_int32,
        ctypes.POINTER(SaiRouteEntry),
        ctypes.c_uint32,
        ctypes.c_void_p,
    )(r_ptrs[0])
    bulk_create_route = ctypes.CFUNCTYPE(
        ctypes.c_int32,
        ctypes.c_uint32,
        ctypes.POINTER(SaiRouteEntry),
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_int32,
        ctypes.POINTER(ctypes.c_int32),
    )(r_ptrs[4])

    # Enable route TABLE_FULL fault for 10.201.99.0/24
    with open(CFG, "w") as f:
        f.write(
            f"enabled=1\nstatus=SAI_STATUS_TABLE_FULL\ntarget_api=route\n"
            f"prefix=10.201.99.0/24\nlog_path={LOG}\n"
        )

    re_hit = make_route("10.201.99.0", "255.255.255.0")
    st_single = create_route(ctypes.byref(re_hit), 0, None)
    assert st_single == -13, f"Expected SAI_STATUS_TABLE_FULL (-13), got {st_single}"

    # Test bulk route create with matching prefix
    arr = (SaiRouteEntry * 1)(re_hit)
    cnts = (ctypes.c_uint32 * 1)(0)
    attrs = (ctypes.c_void_p * 1)(None)
    statuses = (ctypes.c_int32 * 1)(0)
    st_bulk = bulk_create_route(1, arr, cnts, attrs, 1, statuses)
    assert st_bulk == -1 and statuses[0] == -13, f"Bulk expected (-1, -13), got ({st_bulk}, {statuses[0]})"

    # 2. Query SAI_API_FDB (3) and inject SAI_STATUS_INSUFFICIENT_RESOURCES (-4)
    ftbl = ctypes.c_void_p()
    frc = proc.sai_api_query(3, ctypes.byref(ftbl))
    assert frc == 0 and ftbl.value, f"sai_api_query(SAI_API_FDB) failed: {frc}"
    f_ptrs = (ctypes.c_void_p * 9).from_address(ftbl.value)
    create_fdb = ctypes.CFUNCTYPE(
        ctypes.c_int32,
        ctypes.POINTER(SaiFdbEntry),
        ctypes.c_uint32,
        ctypes.c_void_p,
    )(f_ptrs[0])

    with open(CFG, "w") as f:
        f.write(
            f"enabled=1\nstatus=SAI_STATUS_INSUFFICIENT_RESOURCES\ntarget_api=fdb\n"
            f"mac=aa:bb:cc:dd:ee:ff\nlog_path={LOG}\n"
        )
    # Bump mtime/size cleanly (size differs already)
    fe = SaiFdbEntry()
    fe.switch_id = 0x21000000000000
    fe.bv_id = 0x26000000000001
    for i, b in enumerate([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]):
        fe.mac_address[i] = b
    st_fdb = create_fdb(ctypes.byref(fe), 0, None)
    assert st_fdb == -4, f"Expected SAI_STATUS_INSUFFICIENT_RESOURCES (-4), got {st_fdb}"

    # 3. Verify JSONL log entries
    with open(LOG) as f:
        entries = [json.loads(line) for line in f if line.strip()]
    assert len(entries) == 3, f"Expected 3 logged faults, got {len(entries)}"
    assert entries[0]["status"] == -13 and entries[0]["key"] == "10.201.99.0/24"
    assert entries[2]["status"] == -4 and entries[2]["key"] == "aa:bb:cc:dd:ee:ff"

    # 4. Remove trigger config -> pass-through to libsaivs (returns non--13 because uninitialized VS returns -1)
    os.remove(CFG)
    st_pass = create_route(ctypes.byref(re_hit), 0, None)
    assert st_pass != -13, f"Expected pass-through after removing cfg, got {st_pass}"

    print("PASS: libsai_fault.so verified inside docker-sonic-vs:pinned!")
    for e in entries:
        print(" ", json.dumps(e))


if __name__ == "__main__":
    main()
