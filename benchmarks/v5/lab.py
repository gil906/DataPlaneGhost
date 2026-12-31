"""Shared lab facts and helpers for the experiment harnesses (not used by the daemon's logic)."""
from __future__ import annotations

import json
import os
import subprocess
import time
from functools import lru_cache
from pathlib import Path

import redis

ROOT = Path(__file__).resolve().parents[2]
LAB = "dpg5"
FRR = [1, 2, 3, 4]      # leaf index n for FRR leaves
SONIC = [5, 6, 7, 8]    # leaf index n for SONiC-vs leaves


def leaf(n: int) -> str:
    return f"clab-{LAB}-leaf-frr{n}" if n <= 4 else f"clab-{LAB}-leaf-sonic{n - 4}"


def short(n: int) -> str:
    return leaf(n).split("-", 2)[-1]


def host(n: int) -> str:
    return f"clab-{LAB}-host{n}"


def vtep(n: int) -> str:
    return f"10.255.0.{10 + n}"


def gw_host(n: int, t: int) -> str:
    return f"10.10{t}.0.{10 + n}"


def host_mac(n: int, t: int) -> str:
    return f"02:d0:10:0{n}:0{t}:01"


def sh(args, check: bool = True, timeout: float = 30) -> subprocess.CompletedProcess:
    p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(map(str, args))}: rc={p.returncode} {p.stderr.strip()[:300]}")
    return p


def dexec(container: str, script: str, check: bool = True, timeout: float = 30) -> str:
    return sh(["docker", "exec", container, "sh", "-c", script], check, timeout).stdout


def vtysh(container: str, *cmds: str, check: bool = True) -> str:
    args = ["docker", "exec", container, "vtysh"]
    for c in cmds:
        args += ["-c", c]
    return sh(args, check).stdout


@lru_cache(maxsize=None)
def pid(container: str) -> int:
    return int(sh(["docker", "inspect", "-f", "{{.State.Pid}}", container]).stdout)


@lru_cache(maxsize=None)
def ip_of(container: str) -> str:
    return sh(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
               container]).stdout.strip()


def nsip(container: str, *args: str, check: bool = True, tool: str = "ip") -> str:
    """Run host iproute2 (`ip`/`bridge`) inside a leaf's network namespace."""
    return sh(["nsenter", "-t", str(pid(container)), "-n", tool, *args], check).stdout


def nsjson(container: str, *args: str, tool: str = "ip"):
    out = nsip(container, "-j", *args, tool=tool, check=False)
    return json.loads(out) if out.strip() else []


@lru_cache(maxsize=None)
def _redis(ip: str, db: int) -> redis.Redis:
    return redis.Redis(host=ip, db=db, decode_responses=True, socket_timeout=5)


def asic_db(container: str) -> redis.Redis:
    return _redis(ip_of(container), 1)


def appl_db(container: str) -> redis.Redis:
    return _redis(ip_of(container), 0)


def asic_route(container: str, prefix: str) -> list:
    """ASIC_DB ROUTE_ENTRY keys whose dest is `prefix` (independent of the daemon's reader)."""
    return [k for k in asic_db(container).scan_iter(match="ASIC_STATE:SAI_OBJECT_TYPE_ROUTE_ENTRY:*", count=1000)
            if f'"dest":"{prefix}"' in k]


def asic_fdb(container: str, mac: str) -> list:
    return [k for k in asic_db(container).scan_iter(match="ASIC_STATE:SAI_OBJECT_TYPE_FDB_ENTRY:*", count=1000)
            if f'"mac":"{mac.upper()}"' in k]


def asic_nexthop_count(container: str, prefix: str) -> int:
    db = asic_db(container)
    keys = asic_route(container, prefix)
    if not keys:
        return 0
    nh = db.hget(keys[0], "SAI_ROUTE_ENTRY_ATTR_NEXT_HOP_ID")
    if db.exists(f"ASIC_STATE:SAI_OBJECT_TYPE_NEXT_HOP:{nh}"):
        return 1
    return sum(1 for k in db.scan_iter(match="ASIC_STATE:SAI_OBJECT_TYPE_NEXT_HOP_GROUP_MEMBER:*", count=1000)
               if db.hget(k, "SAI_NEXT_HOP_GROUP_MEMBER_ATTR_NEXT_HOP_GROUP_ID") == nh)


def advertise(origin: int, t: int, prefix: str) -> None:
    vtysh(leaf(origin), "conf t", f"ip route {prefix} {gw_host(origin, t)} vrf Vrf_T{t}")


def withdraw(origin: int, t: int, prefix: str) -> None:
    vtysh(leaf(origin), "conf t", f"no ip route {prefix} {gw_host(origin, t)} vrf Vrf_T{t}", check=False)


def bgp_nexthops(container: str, vrf: str, prefix: str) -> list:
    """Best-path next hops in bgpd (bgpd only, so it works while zebra is stopped)."""
    out = sh(["timeout", "8", "docker", "exec", container, "vtysh", "-d", "bgpd", "-c",
              f"show bgp vrf {vrf} ipv4 unicast {prefix} json"], check=False).stdout
    doc = json.loads(out or "{}")
    return [n["ip"] for p in doc.get("paths", []) if p.get("bestpath", {}).get("overall")
            for n in p.get("nexthops", [])]


MAX_LOAD = float(os.environ.get("DPG_MAX_LOAD", "8"))


def wait_quiet(timeout: float = 120.0) -> float:
    """Wait until the 1-minute load average is below MAX_LOAD (the host runs other
    services). Returns the load at which the caller proceeds; it is recorded per trial."""
    end = time.monotonic() + timeout
    while os.getloadavg()[0] >= MAX_LOAD and time.monotonic() < end:
        time.sleep(5)
    return os.getloadavg()[0]


def wait_for(predicate, timeout: float = 20, interval: float = 0.25) -> bool:
    end = time.monotonic() + timeout
    while True:
        if predicate():
            return True
        if time.monotonic() > end:
            return False
        time.sleep(interval)
