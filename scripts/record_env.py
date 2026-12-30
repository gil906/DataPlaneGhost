#!/usr/bin/env python3
"""Record the software/hardware environment of an experiment run as JSON."""
import json
import platform
import subprocess
import sys
from pathlib import Path


def run(*cmd):
    p = subprocess.run(cmd, capture_output=True, text=True)
    return p.stdout.strip() if p.returncode == 0 else f"error: {p.stderr.strip()[:200]}"


def main(out: str) -> None:
    images = ("quay.io/frrouting/frr:10.7.1", "docker-sonic-vs:pinned", "dpg-host:local")
    env = {
        "date_utc": run("date", "-u", "+%F %T"),
        "kernel": platform.release(),
        "cpu": next((l.split(":", 1)[1].strip() for l in Path("/proc/cpuinfo").read_text().splitlines()
                     if l.startswith("model name")), "?"),
        "threads": run("nproc"),
        "mem_total_kib": Path("/proc/meminfo").read_text().split()[1],
        "python": sys.version.split()[0],
        "pip_freeze": run(sys.executable, "-m", "pip", "freeze").splitlines(),
        "docker": run("docker", "version", "--format", "{{.Server.Version}}"),
        "containerlab": run("containerlab", "version"),
        "images": {i: run("docker", "image", "inspect", i, "--format", "{{.Id}} {{.RepoDigests}}") for i in images},
        "frr_in_sonic": run("docker", "exec", "clab-dpg5-leaf-sonic1", "vtysh", "-c", "show version"),
        "sonic_syncd_cmdline": run("docker", "exec", "clab-dpg5-leaf-sonic1", "sh", "-c", "tr '\\0' ' ' < /proc/$(pgrep -x syncd)/cmdline"),
        "sai_wrapper_sha256": run("sha256sum", "benchmarks/sai_wrapper/libsai_fault.so"),
        "git_commit": run("git", "rev-parse", "HEAD"),
        "git_dirty": run("git", "status", "--porcelain"),
    }
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_text(json.dumps(env, indent=1))
    print("wrote", out)


if __name__ == "__main__":
    main(sys.argv[1])
