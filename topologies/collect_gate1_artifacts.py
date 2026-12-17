#!/usr/bin/env python3
"""Collect real pinned versions/digests and live het_clos fabric health into JSON manifests."""

import hashlib
import json
import os
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

RESULTS_DIR = Path("/mnt/media/ieee/lab/results")
TOPO_DIR = Path("/mnt/media/ieee/lab/topologies")
DOWNLOADS_DIR = Path("/mnt/media/ieee/lab/downloads")


def run(cmd: list[str], check: bool = True) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True, check=check)
    return res.stdout.strip()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def collect_pinned_manifest() -> dict:
    apt_pkgs = [
        "libbpf-dev", "llvm", "pkg-config", "libelf-dev", "zlib1g-dev",
        "redis-tools", "poppler-utils", "iproute2", "jq", "bridge-utils",
        "python3-venv", "python3-pip", "curl", "ca-certificates", "tcpdump",
        "iperf3", "texlive-latex-base", "texlive-latex-extra",
        "texlive-publishers", "texlive-fonts-recommended", "texlive-science",
    ]
    apt_versions = {}
    for pkg in apt_pkgs:
        try:
            apt_versions[pkg] = run(["dpkg-query", "-W", "-f=${Version}", pkg])
        except subprocess.CalledProcessError:
            apt_versions[pkg] = "NOT_INSTALLED"

    clab_bin = Path(shutil.which("containerlab"))
    gnmic_bin = Path(shutil.which("gnmic"))

    def docker_img_info(img: str) -> dict:
        raw = json.loads(run(["docker", "inspect", img]))[0]
        return {
            "image": img,
            "id": raw.get("Id"),
            "repo_tags": raw.get("RepoTags", []),
            "repo_digests": raw.get("RepoDigests", []),
            "size_bytes": raw.get("Size"),
            "created": raw.get("Created"),
        }

    pip_freeze = run(["/mnt/media/ieee/lab/.venv/bin/pip", "freeze"]).splitlines()
    pip_map = {}
    for line in pip_freeze:
        if "==" in line:
            k, v = line.split("==", 1)
            pip_map[k] = v

    sonic_tar = DOWNLOADS_DIR / "docker-sonic-vs-202611.gz"
    sonic_version_yml = run([
        "docker", "run", "--rm", "--entrypoint", "/bin/cat",
        "docker-sonic-vs:pinned", "/etc/sonic/sonic_version.yml",
    ])

    manifest = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "host": {
            "hostname": run(["hostname"]),
            "kernel": run(["uname", "-r"]),
            "arch": run(["uname", "-m"]),
            "btf_vmlinux_exists": Path("/sys/kernel/btf/vmlinux").exists(),
            "docker_version": run(["docker", "version", "--format", "{{.Server.Version}}"]),
            "cpu_count": os.cpu_count(),
        },
        "cli_tools": {
            "containerlab": {
                "path": str(clab_bin),
                "version_output": run(["containerlab", "version"]),
                "binary_sha256": sha256_file(clab_bin),
                "deb_sha256": sha256_file(DOWNLOADS_DIR / "containerlab_0.83.0_linux_amd64.deb"),
                "source_url": "https://github.com/srl-labs/containerlab/releases/download/v0.83.0/containerlab_0.83.0_linux_amd64.deb",
            },
            "gnmic": {
                "path": str(gnmic_bin),
                "version_output": run(["gnmic", "version"]),
                "binary_sha256": sha256_file(gnmic_bin),
                "deb_sha256": sha256_file(DOWNLOADS_DIR / "gnmic_0.50.0_Linux_x86_64.deb"),
                "source_url": "https://github.com/openconfig/gnmic/releases/download/v0.50.0/gnmic_0.50.0_Linux_x86_64.deb",
            },
            "bpftool": run(["bpftool", "version"]).splitlines()[0],
            "clang": run(["clang", "--version"]).splitlines()[0],
            "llc": run(["llc", "--version"]).splitlines()[0],
            "libbpf_pkgconfig": run(["pkg-config", "--modversion", "libbpf"]),
            "pdflatex": run(["pdflatex", "--version"]).splitlines()[0],
            "bibtex": run(["bibtex", "--version"]).splitlines()[0],
            "redis_cli": run(["redis-cli", "--version"]),
        },
        "nos_and_host_images": {
            "frr": docker_img_info("quay.io/frrouting/frr:10.7.1"),
            "sonic_vs": {
                **docker_img_info("docker-sonic-vs:pinned"),
                "source_api_url": "https://sonic-build.azurewebsites.net/api/sonic/artifacts?branchName=202611&platform=vs&target=target/docker-sonic-vs.gz",
                "azure_pipelines_build_id": 1291244,
                "azure_pipelines_build_number": "20261129.5",
                "azure_pipelines_branch": "refs/heads/202611",
                "azure_pipelines_source_commit": "b2fe5c83d632f02046e64e63ac24d885d763bae9",
                "azure_pipelines_finish_time": "2026-11-29T20:39:38.4260499Z",
                "azure_pipelines_url": "https://dev.azure.com/mssonic/be1b070f-be15-4154-aade-b1d3bfb17054/_build/results?buildId=1291244",
                "tarball_path": str(sonic_tar),
                "tarball_bytes": sonic_tar.stat().st_size,
                "tarball_sha256": sha256_file(sonic_tar),
                "sonic_version_yml": sonic_version_yml,
            },
            "alpine_base": docker_img_info("alpine:3.21"),
            "dpg_host": docker_img_info("dpg-host:local"),
        },
        "python_venv": {
            "path": "/mnt/media/ieee/lab/.venv",
            "python_version": run(["/mnt/media/ieee/lab/.venv/bin/python", "--version"]),
            "key_packages": {
                k: pip_map.get(k)
                for k in ["exabgp", "redis", "pyroute2", "matplotlib", "numpy", "scipy", "pandas", "psutil", "pytest"]
            },
            "requirements_frozen_file": "/mnt/media/ieee/lab/results/requirements_frozen.txt",
        },
        "apt_packages": apt_versions,
        "topologies": {
            "het_clos": str(TOPO_DIR / "het_clos.clab.yml"),
            "stress_clos": str(TOPO_DIR / "stress_clos.clab.yml"),
            "scale_clos": str(TOPO_DIR / "scale_clos.clab.yml"),
        },
    }
    return manifest


def collect_fabric_health() -> dict:
    inspect_raw = json.loads(run(["containerlab", "inspect", "-t", str(TOPO_DIR / "het_clos.clab.yml"), "--format", "json"]))
    if isinstance(inspect_raw, dict):
        containers = inspect_raw.get("het-clos") or inspect_raw.get("containers") or next(iter(inspect_raw.values()), [])
    else:
        containers = inspect_raw

    # Docker stats for RAM
    cnames = sorted([c["name"] for c in containers])
    stats_out = run(["docker", "stats", "--no-stream", "--format", "{{.Name}}\t{{.MemUsage}}\t{{.CPUPerc}}"] + cnames)
    ram_map = {}
    total_mib = 0.0
    for line in stats_out.splitlines():
        parts = line.split("\t")
        if len(parts) == 3:
            name, mem_u, cpu_p = parts
            used_str = mem_u.split("/")[0].strip()
            m = re.match(r"([0-9.]+)\s*(KiB|MiB|GiB)", used_str)
            mib = 0.0
            if m:
                val, unit = float(m.group(1)), m.group(2)
                mib = val / 1024.0 if unit == "KiB" else (val * 1024.0 if unit == "GiB" else val)
            total_mib += mib
            ram_map[name] = {"mem_usage": mem_u, "mem_mib": round(mib, 2), "cpu_perc": cpu_p}

    # BGP & EVPN & BMP checks on all 12 switches
    switches = (
        [f"spine{i}" for i in range(1, 5)]
        + [f"leaf-frr{i}" for i in range(1, 5)]
        + [f"leaf-sonic{i}" for i in range(1, 5)]
    )
    bgp_health = {}
    for sw in switches:
        cname = f"clab-het-clos-{sw}"
        v4 = json.loads(run(["docker", "exec", cname, "vtysh", "-c", "show bgp ipv4 unicast summary json"]))
        evpn = json.loads(run(["docker", "exec", cname, "vtysh", "-c", "show bgp l2vpn evpn summary json"]))
        v4_est = sum(1 for p in v4.get("peers", {}).values() if p.get("state") == "Established")
        evpn_est = sum(1 for p in evpn.get("peers", {}).values() if p.get("state") == "Established")
        entry = {
            "ipv4_peers_total": len(v4.get("peers", {})),
            "ipv4_peers_established": v4_est,
            "evpn_peers_total": len(evpn.get("peers", {})),
            "evpn_peers_established": evpn_est,
        }
        if sw.startswith("leaf-"):
            evpn_txt = run(["docker", "exec", cname, "vtysh", "-c", "show bgp l2vpn evpn"])
            entry["evpn_routes"] = {
                "type2": len(re.findall(r"\[2\]:", evpn_txt)),
                "type3": len(re.findall(r"\[3\]:", evpn_txt)),
                "type5": len(re.findall(r"\[5\]:", evpn_txt)),
            }
            bmp_txt = run(["docker", "exec", cname, "vtysh", "-c", "show bmp"])
            entry["bmp_loc_rib"] = {
                "configured": 'Targets "dpg"' in bmp_txt,
                "ipv4_unicast_loc_rib": "Route Monitoring IPv4 unicast loc-rib" in bmp_txt,
                "l2vpn_evpn_loc_rib": "Route Monitoring l2vpn evpn loc-rib" in bmp_txt,
                "target_endpoint": "172.31.100.1:11019",
            }
        bgp_health[sw] = entry

    # FRR leaf Linux FIB & VXLAN FDB
    frr_dp = {}
    for i in range(1, 5):
        sw = f"leaf-frr{i}"
        cname = f"clab-het-clos-{sw}"
        vrf_routes = {}
        for t in range(1, 5):
            r = run(["docker", "exec", cname, "ip", "route", "show", "vrf", f"Vrf_T{t}"])
            vrf_routes[f"Vrf_T{t}"] = len([x for x in r.splitlines() if x.strip()])
        fdb_all = run(["docker", "exec", cname, "bridge", "fdb", "show"])
        remote_fdb = len([x for x in fdb_all.splitlines() if "dst 10.255.0." in x])
        frr_dp[sw] = {"vrf_fib_route_counts": vrf_routes, "remote_vtep_fdb_entries": remote_fdb}

    # SONiC-vs ASIC_DB & daemons
    sonic_dp = {}
    sai_types = [
        "SAI_OBJECT_TYPE_ROUTE_ENTRY",
        "SAI_OBJECT_TYPE_NEXT_HOP_GROUP",
        "SAI_OBJECT_TYPE_NEXT_HOP_GROUP_MEMBER",
        "SAI_OBJECT_TYPE_NEXT_HOP",
        "SAI_OBJECT_TYPE_TUNNEL",
        "SAI_OBJECT_TYPE_FDB_ENTRY",
        "SAI_OBJECT_TYPE_VIRTUAL_ROUTER",
    ]
    for i in range(1, 5):
        sw = f"leaf-sonic{i}"
        cname = f"clab-het-clos-{sw}"
        mgmt_ip = f"172.31.100.12{i}"
        sup_raw = run(["docker", "exec", cname, "supervisorctl", "status"], check=False)
        daemons = {}
        for d in ["redis-server", "syncd", "orchagent", "bgpd", "zebra", "fpmsyncd", "neighsyncd", "fdbsyncd", "vrfmgrd", "vxlanmgrd"]:
            m = re.search(rf"^{re.escape(d)}\s+(\S+)", sup_raw, re.MULTILINE)
            daemons[d] = m.group(1) if m else "MISSING"
        sai_counts = {}
        for obj in sai_types:
            keys = run(["redis-cli", "-h", mgmt_ip, "-p", "6379", "-n", "1", "KEYS", f"ASIC_STATE:{obj}:*"])
            sai_counts[obj] = len([x for x in keys.splitlines() if x.strip()])
        ks_evt = run(["redis-cli", "-h", mgmt_ip, "-p", "6379", "-n", "1", "CONFIG", "GET", "notify-keyspace-events"]).splitlines()[-1]
        sonic_dp[sw] = {
            "redis_endpoint": f"{mgmt_ip}:6379",
            "asic_db_index": 1,
            "notify_keyspace_events": ks_evt,
            "notify_keyspace_includes_Kgh_dollar": ("A" in ks_evt and "K" in ks_evt) or all(c in ks_evt for c in "Kgh$"),
            "daemons": daemons,
            "asic_db_counts": sai_counts,
        }

    # End-to-end ping matrix across FRR<->FRR, FRR<->SONiC, SONiC<->SONiC and all 4 tenant VRFs
    ping_tests = [
        ("frr_to_frr_l2_t1", "host1", "Vrf_T1", None, "10.101.0.12"),
        ("frr_to_frr_l3_irb_t1", "host1", "Vrf_T1", "10.201.1.1", "10.201.2.1"),
        ("frr_to_sonic_l2_t1", "host1", "Vrf_T1", None, "10.101.0.15"),
        ("frr_to_sonic_l3_irb_t1", "host1", "Vrf_T1", "10.201.1.1", "10.201.5.1"),
        ("sonic_to_sonic_l2_t1", "host5", "Vrf_T1", None, "10.101.0.16"),
        ("sonic_to_sonic_l3_irb_t1", "host5", "Vrf_T1", "10.201.5.1", "10.201.6.1"),
        ("frr_to_sonic_l3_irb_t2", "host2", "Vrf_T2", "10.202.2.1", "10.202.6.1"),
        ("frr_to_sonic_l3_irb_t3", "host3", "Vrf_T3", "10.203.3.1", "10.203.7.1"),
        ("frr_to_sonic_l3_irb_t4", "host4", "Vrf_T4", "10.204.4.1", "10.204.8.1"),
    ]
    ping_results = {}
    for label, src_host, vrf, src_ip, dst_ip in ping_tests:
        cmd = ["docker", "exec", f"clab-het-clos-{src_host}", "ip", "vrf", "exec", vrf, "ping", "-c", "3", "-W", "2"]
        if src_ip:
            cmd += ["-I", src_ip]
        cmd.append(dst_ip)
        res = subprocess.run(cmd, capture_output=True, text=True)
        out = res.stdout
        m_loss = re.search(r"(\d+)% packet loss", out)
        m_rtt = re.search(r"min/avg/max/mdev = ([0-9.]+)/([0-9.]+)/([0-9.]+)/([0-9.]+) ms", out)
        ping_results[label] = {
            "src_host": src_host,
            "vrf": vrf,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "success": res.returncode == 0 and (m_loss is not None and int(m_loss.group(1)) == 0),
            "packet_loss_pct": int(m_loss.group(1)) if m_loss else 100,
            "rtt_avg_ms": float(m_rtt.group(2)) if m_rtt else None,
        }

    # Validate all 3 topologies via containerlab offline parser without deploying
    yaml_validation = {}
    for fname, lab in [("het_clos.clab.yml", "het-clos"), ("stress_clos.clab.yml", "stress-clos"), ("scale_clos.clab.yml", "scale-clos")]:
        fpath = TOPO_DIR / fname
        res = subprocess.run(
            ["containerlab", "graph", "-t", str(fpath), "--offline", "--mermaid"],
            capture_output=True,
            text=True,
        )
        if lab != "het-clos":
            shutil.rmtree(TOPO_DIR / f"clab-{lab}", ignore_errors=True)
        else:
            shutil.rmtree(TOPO_DIR / "clab-het-clos" / "graph", ignore_errors=True)
        yaml_validation[fname] = {
            "valid": res.returncode == 0 and "Created mermaid diagram file" in (res.stdout + res.stderr),
            "rc": res.returncode,
        }

    all_running = len(containers) == 20 and all(c.get("state") == "running" for c in containers)
    all_bgp_ok = all(
        v["ipv4_peers_established"] == v["ipv4_peers_total"]
        and v["evpn_peers_established"] == v["evpn_peers_total"]
        and v["ipv4_peers_total"] > 0
        for v in bgp_health.values()
    )
    all_pings_ok = all(v["success"] for v in ping_results.values())

    return {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "topology": str(TOPO_DIR / "het_clos.clab.yml"),
        "lab_name": "het-clos",
        "mgmt_network": "clab-het-clos",
        "mgmt_subnet": "172.31.100.0/24",
        "bmp_collector_endpoint": "172.31.100.1:11019",
        "summary": {
            "containers_total": len(containers),
            "all_20_containers_running": all_running,
            "all_bgp_and_evpn_established": all_bgp_ok,
            "all_end_to_end_pings_passed": all_pings_ok,
            "total_clos_ram_mib": round(total_mib, 2),
            "total_clos_ram_gib": round(total_mib / 1024.0, 3),
        },
        "containers": [
            {
                "name": c["name"],
                "kind": c["kind"],
                "image": c["image"],
                "state": c["state"],
                "ipv4_address": c["ipv4_address"],
                **ram_map.get(c["name"], {}),
            }
            for c in sorted(containers, key=lambda x: x["name"])
        ],
        "bgp_evpn_bmp": bgp_health,
        "frr_data_plane": frr_dp,
        "sonic_data_plane": sonic_dp,
        "end_to_end_pings": ping_results,
        "topology_yaml_validation": yaml_validation,
    }


def main() -> None:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    manifest = collect_pinned_manifest()
    (RESULTS_DIR / "pinned_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print("Wrote", RESULTS_DIR / "pinned_manifest.json")

    health = collect_fabric_health()
    (RESULTS_DIR / "fabric_health.json").write_text(json.dumps(health, indent=2) + "\n")
    print("Wrote", RESULTS_DIR / "fabric_health.json")
    print(json.dumps(health["summary"], indent=2))
    print("YAML validation:", json.dumps(health["topology_yaml_validation"]))
    print("Pings:", json.dumps({k: (v["success"], v["rtt_avg_ms"]) for k, v in health["end_to_end_pings"].items()}))


if __name__ == "__main__":
    main()
