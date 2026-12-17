#!/usr/bin/env python3
"""Generate Containerlab topologies and per-node configs for DataPlaneGhost (T23).

Topologies generated:
  1. het_clos.clab.yml    - 20-container Primary Heterogeneous Clos
                            (4 FRR spines, 4 FRR leaves, 4 SONiC-vs leaves, 8 multi-tenant hosts)
  2. stress_clos.clab.yml - 20-container CPU-Pinned Stress Clos (cpu: 2 per leaf)
  3. scale_clos.clab.yml  - 24-container Homogeneous Scale Clos
                            (4 FRR spines, 12 FRR leaves, 8 multi-tenant hosts)
"""

import json
import os
from pathlib import Path

BASE_DIR = Path("/mnt/media/ieee/lab/topologies")
FRR_IMAGE = "quay.io/frrouting/frr:10.7.1"
SONIC_IMAGE = "docker-sonic-vs:pinned"
HOST_IMAGE = "dpg-host:local"

TENANTS = [
    {"id": 1, "vrf": "Vrf_T1", "l2vlan": 101, "l2vni": 1001, "l3vlan": 4001, "l3vni": 5001, "vrf_table": 1001, "l2net": "10.101.0", "l3net": "10.201"},
    {"id": 2, "vrf": "Vrf_T2", "l2vlan": 102, "l2vni": 1002, "l3vlan": 4002, "l3vni": 5002, "vrf_table": 1002, "l2net": "10.102.0", "l3net": "10.202"},
    {"id": 3, "vrf": "Vrf_T3", "l2vlan": 103, "l2vni": 1003, "l3vlan": 4003, "l3vni": 5003, "vrf_table": 1003, "l2net": "10.103.0", "l3net": "10.203"},
    {"id": 4, "vrf": "Vrf_T4", "l2vlan": 104, "l2vni": 1004, "l3vlan": 4004, "l3vni": 5004, "vrf_table": 1004, "l2net": "10.104.0", "l3net": "10.204"},
]


def write_file(path: Path, content: str, executable: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    if executable:
        os.chmod(path, 0o755)


def frr_daemons_content(enable_bmp: bool = False) -> str:
    bgpd_opts = '   -A 127.0.0.1 -M bmp' if enable_bmp else '   -A 127.0.0.1'
    return f"""bgpd=yes
ospfd=no
ospf6d=no
ripd=no
ripngd=no
isisd=no
pimd=no
pim6d=no
ldpd=no
nhrpd=no
eigrpd=no
babeld=no
sharpd=no
pbrd=no
bfdd=yes
fabricd=no
vrrpd=no
pathd=no

vtysh_enable=yes
zebra_options="  -A 127.0.0.1 -s 90000000"
mgmtd_options="  -A 127.0.0.1"
bgpd_options="{bgpd_opts}"
bfdd_options="   -A 127.0.0.1"
"""


def frr_vtysh_conf() -> str:
    return "service integrated-vtysh-config\n"


def spine_frr_conf(spine_idx: int, leaf_count: int) -> str:
    router_id = f"10.255.0.{spine_idx}"
    lines = [
        "frr version 10.7.1",
        "frr defaults datacenter",
        f"hostname spine{spine_idx}",
        "log syslog informational",
        "service integrated-vtysh-config",
        "!",
        "interface lo",
        f" ip address {router_id}/32",
        "exit",
        "!",
    ]
    for leaf_idx in range(1, leaf_count + 1):
        spine_ip = f"10.0.{spine_idx}.{2 * (leaf_idx - 1)}"
        lines += [
            f"interface eth{leaf_idx}",
            f" ip address {spine_ip}/31",
            "exit",
            "!",
        ]

    lines += [
        "router bgp 65000",
        f" bgp router-id {router_id}",
        " bgp log-neighbor-changes",
        " no bgp ebgp-requires-policy",
        " bgp bestpath as-path multipath-relax",
        " timers bgp 3 9",
        " neighbor LEAVES peer-group",
        " neighbor LEAVES timers connect 3",
    ]
    for leaf_idx in range(1, leaf_count + 1):
        leaf_ip = f"10.0.{spine_idx}.{2 * (leaf_idx - 1) + 1}"
        leaf_asn = 65100 + leaf_idx
        lines += [
            f" neighbor {leaf_ip} remote-as {leaf_asn}",
            f" neighbor {leaf_ip} peer-group LEAVES",
        ]

    lines += [
        " !",
        " address-family ipv4 unicast",
        "  redistribute connected",
        "  maximum-paths 16",
        "  neighbor LEAVES activate",
        " exit-address-family",
        " !",
        " address-family l2vpn evpn",
        "  neighbor LEAVES activate",
        "  neighbor LEAVES attribute-unchanged next-hop",
        "  retain route-target all",
        " exit-address-family",
        "exit",
        "!",
        "line vty",
        "!",
        "end",
        "",
    ]
    return "\n".join(lines)


def spine_setup_script(spine_idx: int, leaf_count: int) -> str:
    cmds = [
        "#!/bin/sh",
        "set -e",
        "sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true",
        "sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true",
        "sysctl -w net.ipv4.conf.default.rp_filter=0 >/dev/null 2>&1 || true",
    ]
    for i in range(1, leaf_count + 1):
        cmds.append(f"ip link set dev eth{i} mtu 9000 up")
        cmds.append(f"sysctl -w net.ipv4.conf.eth{i}.rp_filter=0 >/dev/null 2>&1 || true")
    cmds += [
        "for i in $(seq 1 20); do vtysh -c 'show version' >/dev/null 2>&1 && break; sleep 0.5; done",
        "vtysh -b >/dev/null 2>&1 || true",
    ]
    return "\n".join(cmds) + "\n"


def frr_leaf_net_setup(leaf_name: str, leaf_idx: int, has_host: bool) -> str:
    vtep_ip = f"10.255.0.{10 + leaf_idx}"
    cmds = [
        "#!/bin/sh",
        "set -e",
        "sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true",
        "sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true",
        "sysctl -w net.ipv4.conf.default.rp_filter=0 >/dev/null 2>&1 || true",
        "sysctl -w net.ipv4.tcp_l3mdev_accept=1 >/dev/null 2>&1 || true",
        "sysctl -w net.ipv4.udp_l3mdev_accept=1 >/dev/null 2>&1 || true",
        "sysctl -w net.ipv4.conf.all.arp_ignore=1 >/dev/null 2>&1 || true",
        "sysctl -w net.ipv4.conf.all.arp_announce=2 >/dev/null 2>&1 || true",
        f"ip addr replace {vtep_ip}/32 dev lo",
    ]
    for s in range(1, 5):
        leaf_ip = f"10.0.{s}.{2 * (leaf_idx - 1) + 1}"
        cmds.append(f"ip link set dev eth{s} mtu 9000 up")
        cmds.append(f"ip addr replace {leaf_ip}/31 dev eth{s}")
        cmds.append(f"sysctl -w net.ipv4.conf.eth{s}.rp_filter=0 >/dev/null || true")

    if has_host:
        cmds.append("ip link set dev eth5 mtu 1500 up")

    for t in TENANTS:
        vrf = t["vrf"]
        tbl = t["vrf_table"]
        l2vlan = t["l2vlan"]
        l2vni = t["l2vni"]
        l3vlan = t["l3vlan"]
        l3vni = t["l3vni"]
        l2gw = f"{t['l2net']}.{leaf_idx}/24"
        mac_l2 = f"02:d0:00:{leaf_idx:02x}:{t['id']:02x}:01"
        mac_l3 = f"02:d0:00:{leaf_idx:02x}:{t['id']:02x}:ff"

        cmds += [
            f"# Tenant {t['id']}: {vrf} (L2VNI {l2vni}, L3VNI {l3vni})",
            f"ip link show {vrf} >/dev/null 2>&1 || ip link add {vrf} type vrf table {tbl}",
            f"ip link set dev {vrf} up",
            f"ip route replace unreachable default table {tbl} metric 4278198272 || true",
            # L3VNI bridge + vxlan
            f"ip link show br{l3vlan} >/dev/null 2>&1 || ip link add br{l3vlan} type bridge stp_state 0",
            f"ip link set dev br{l3vlan} address {mac_l3} master {vrf} mtu 1500 up",
            f"ip link show vxlan{l3vni} >/dev/null 2>&1 || ip link add vxlan{l3vni} type vxlan id {l3vni} dstport 4789 local {vtep_ip} nolearning",
            f"ip link set dev vxlan{l3vni} master br{l3vlan} mtu 1500 up",
            f"bridge link set dev vxlan{l3vni} neigh_suppress on learning off || true",
            # L2VNI bridge + vxlan + SVI
            f"ip link show br{l2vlan} >/dev/null 2>&1 || ip link add br{l2vlan} type bridge stp_state 0",
            f"ip link set dev br{l2vlan} address {mac_l2} master {vrf} mtu 1500 up",
            f"ip addr replace {l2gw} dev br{l2vlan}",
            f"ip link show vxlan{l2vni} >/dev/null 2>&1 || ip link add vxlan{l2vni} type vxlan id {l2vni} dstport 4789 local {vtep_ip} nolearning",
            f"ip link set dev vxlan{l2vni} master br{l2vlan} mtu 1500 up",
            f"bridge link set dev vxlan{l2vni} neigh_suppress on learning off || true",
            f"sysctl -w net.ipv4.conf.br{l2vlan}.rp_filter=0 >/dev/null || true",
            f"sysctl -w net.ipv4.conf.br{l3vlan}.rp_filter=0 >/dev/null || true",
        ]
        if has_host:
            cmds += [
                f"ip link show eth5.{l2vlan} >/dev/null 2>&1 || ip link add link eth5 name eth5.{l2vlan} type vlan id {l2vlan}",
                f"ip link set dev eth5.{l2vlan} master br{l2vlan} up",
            ]
        else:
            # For extra leaves in scale_clos without a host container, attach a local dummy IP in the tenant VRF
            cmds += [
                f"ip link show dum_t{t['id']} >/dev/null 2>&1 || ip link add dum_t{t['id']} type dummy",
                f"ip link set dev dum_t{t['id']} master {vrf} up",
                f"ip addr replace {t['l3net']}.{leaf_idx}.1/24 dev dum_t{t['id']}",
            ]

    cmds += [
        "for i in $(seq 1 30); do vtysh -c 'show bgp summary' >/dev/null 2>&1 && break; sleep 0.5; done",
        "vtysh -b >/dev/null 2>&1 || true",
    ]

    return "\n".join(cmds) + "\n"


def frr_leaf_conf(leaf_name: str, leaf_idx: int, bmp_host_ip: str, has_host: bool, is_sonic: bool = False) -> str:
    asn = 65100 + leaf_idx
    vtep_ip = f"10.255.0.{10 + leaf_idx}"
    lines = [
        "frr version 10.7.1",
        "frr defaults datacenter",
        f"hostname {leaf_name}",
        "log syslog informational",
        "service integrated-vtysh-config",
        "!",
    ]
    if is_sonic:
        lines += [
            "zebra nexthop kernel enable",
            "no fpm use-next-hop-groups",
            "fpm address 127.0.0.1",
            "zebra nexthop-group keep 1",
            "!",
        ]

    for t in TENANTS:
        lines += [
            f"vrf {t['vrf']}",
            f" vni {t['l3vni']}",
            "exit-vrf",
            "!",
        ]
        if has_host:
            host_ip = f"{t['l2net']}.{10 + leaf_idx}"
            lines.append(f"ip route {t['l3net']}.{leaf_idx}.0/24 {host_ip} vrf {t['vrf']}")

    lines += [
        "!",
        f"router bgp {asn}",
        f" bgp router-id {vtep_ip}",
        " bgp log-neighbor-changes",
        " no bgp ebgp-requires-policy",
        " bgp bestpath as-path multipath-relax",
        " timers bgp 3 9",
        " neighbor SPINES peer-group",
        " neighbor SPINES remote-as 65000",
        " neighbor SPINES timers connect 3",
    ]
    for s in range(1, 5):
        spine_ip = f"10.0.{s}.{2 * (leaf_idx - 1)}"
        lines.append(f" neighbor {spine_ip} peer-group SPINES")

    lines += [
        " !",
        " address-family ipv4 unicast",
        f"  network {vtep_ip}/32",
        "  maximum-paths 4",
        "  neighbor SPINES activate",
        " exit-address-family",
        " !",
        " address-family l2vpn evpn",
        "  neighbor SPINES activate",
        "  advertise-all-vni",
        "  advertise-svi-ip",
        " exit-address-family",
        " !",
        " bmp targets dpg",
        f"  bmp connect {bmp_host_ip} port 11019 min-retry 1000 max-retry 5000",
        "  bmp monitor ipv4 unicast loc-rib",
        "  bmp monitor l2vpn evpn loc-rib",
        " exit",
        "exit",
        "!",
    ]

    for t in TENANTS:
        lines += [
            f"router bgp {asn} vrf {t['vrf']}",
            f" bgp router-id {vtep_ip}",
            " bgp log-neighbor-changes",
            " !",
            " address-family ipv4 unicast",
            "  redistribute connected",
            "  redistribute static",
            " exit-address-family",
            " !",
            " address-family l2vpn evpn",
            "  advertise ipv4 unicast",
            " exit-address-family",
            "exit",
            "!",
        ]

    lines += [
        "line vty",
        "!",
        "end",
        "",
    ]
    return "\n".join(lines)


def sonic_config_db(leaf_name: str, leaf_idx: int) -> dict:
    asn = 65100 + leaf_idx
    vtep_ip = f"10.255.0.{10 + leaf_idx}"
    # SONiC Force10-S6000 lanemap: eth1->Ethernet0, eth2->Ethernet4, eth3->Ethernet8, eth4->Ethernet12, eth5->Ethernet16
    port_defs = [
        ("Ethernet0", "25,26,27,28", "fortyGigE0/0", "0"),
        ("Ethernet4", "29,30,31,32", "fortyGigE0/4", "1"),
        ("Ethernet8", "33,34,35,36", "fortyGigE0/8", "2"),
        ("Ethernet12", "37,38,39,40", "fortyGigE0/12", "3"),
        ("Ethernet16", "45,46,47,48", "fortyGigE0/16", "4"),
    ]
    ports = {}
    for pname, lanes, alias, idx in port_defs:
        ports[pname] = {
            "admin_status": "up",
            "alias": alias,
            "index": idx,
            "lanes": lanes,
            "mtu": "9100",
            "speed": "40000",
        }

    interfaces = {}
    spine_ports = ["Ethernet0", "Ethernet4", "Ethernet8", "Ethernet12"]
    for s, pname in enumerate(spine_ports, start=1):
        leaf_ip = f"10.0.{s}.{2 * (leaf_idx - 1) + 1}"
        interfaces[pname] = {}
        interfaces[f"{pname}|{leaf_ip}/31"] = {}

    vrfs = {}
    vlans = {}
    vlan_members = {}
    vlan_interfaces = {}
    vxlan_maps = {}

    for t in TENANTS:
        vrf = t["vrf"]
        l2v = f"Vlan{t['l2vlan']}"
        l3v = f"Vlan{t['l3vlan']}"
        vrfs[vrf] = {"vni": str(t["l3vni"])}
        vlans[l2v] = {"vlanid": str(t["l2vlan"])}
        vlans[l3v] = {"vlanid": str(t["l3vlan"])}
        vlan_members[f"{l2v}|Ethernet16"] = {"tagging_mode": "tagged"}
        vlan_interfaces[l2v] = {"vrf_name": vrf}
        vlan_interfaces[f"{l2v}|{t['l2net']}.{leaf_idx}/24"] = {}
        vlan_interfaces[l3v] = {"vrf_name": vrf}
        vxlan_maps[f"vtep|map_{t['l2vni']}_{l2v}"] = {"vlan": l2v, "vni": str(t["l2vni"])}
        vxlan_maps[f"vtep|map_{t['l3vni']}_{l3v}"] = {"vlan": l3v, "vni": str(t["l3vni"])}

    return {
        "DEVICE_METADATA": {
            "localhost": {
                "bgp_asn": str(asn),
                "buffer_model": "traditional",
                "default_bgp_status": "up",
                "default_pfcwd_status": "disable",
                "docker_routing_config_mode": "separated",
                "hostname": leaf_name,
                "hwsku": "Force10-S6000",
                "platform": "x86_64-kvm_x86_64-r0",
                "type": "LeafRouter",
            }
        },
        "PORT": ports,
        "LOOPBACK_INTERFACE": {
            "Loopback0": {},
            f"Loopback0|{vtep_ip}/32": {},
        },
        "INTERFACE": interfaces,
        "VRF": vrfs,
        "VLAN": vlans,
        "VLAN_MEMBER": vlan_members,
        "VLAN_INTERFACE": vlan_interfaces,
        "VXLAN_TUNNEL": {
            "vtep": {
                "src_ip": vtep_ip,
            }
        },
        "VXLAN_EVPN_NVO": {
            "nvo1": {
                "source_vtep": "vtep",
            }
        },
        "VXLAN_TUNNEL_MAP": vxlan_maps,
    }


def sonic_boot_script() -> str:
    return """#!/bin/bash
set -e

# Containerlab's sonic-vs kind launches /usr/local/bin/supervisord automatically during PostDeploy.
# Wait for redis, orchagent, zebra, bgpd, fpmsyncd, and Vrf_T1 to come up cleanly.
for i in $(seq 1 90); do
    if supervisorctl status bgpd 2>/dev/null | grep -q RUNNING && \\
       supervisorctl status orchagent 2>/dev/null | grep -q RUNNING && \\
       supervisorctl status fpmsyncd 2>/dev/null | grep -q RUNNING && \\
       ip link show Vrf_T1 >/dev/null 2>&1 && \\
       vtysh -c 'show version' >/dev/null 2>&1; then
        break
    fi
    sleep 1
done

# Ensure Redis ASIC_DB keyspace notifications include Kgh$ (AKE is a strict superset keeping SONiC SubscriberStateTable healthy)
redis-cli -n 1 CONFIG SET notify-keyspace-events AKE >/dev/null 2>&1 || true

# Apply FRR BGP/EVPN/BMP configuration cleanly
sleep 2
sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.default.rp_filter=0 >/dev/null 2>&1 || true
vtysh -f /etc/sonic/dpg-frr.conf
vtysh -c "write memory" >/dev/null 2>&1 || true
"""


def host_setup_script(host_idx: int) -> str:
    cmds = [
        "#!/bin/bash",
        "set -e",
        "ip link set dev eth1 mtu 1500 up",
        "sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true",
        "sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true",
        "sysctl -w net.ipv4.conf.default.rp_filter=0 >/dev/null 2>&1 || true",
    ]
    for t in TENANTS:
        vrf = t["vrf"]
        tbl = t["vrf_table"]
        vlan = t["l2vlan"]
        host_ip = f"{t['l2net']}.{10 + host_idx}/24"
        gw_ip = f"{t['l2net']}.{host_idx}"
        routed_ip = f"{t['l3net']}.{host_idx}.1/24"
        mac = f"02:d0:10:{host_idx:02x}:{t['id']:02x}:01"
        cmds += [
            f"ip link show {vrf} >/dev/null 2>&1 || ip link add {vrf} type vrf table {tbl}",
            f"ip link set dev {vrf} up",
            f"ip link show eth1.{vlan} >/dev/null 2>&1 || ip link add link eth1 name eth1.{vlan} type vlan id {vlan}",
            f"ip link set dev eth1.{vlan} address {mac} master {vrf} up",
            f"ip addr replace {host_ip} dev eth1.{vlan}",
            f"ip link show lo_t{t['id']} >/dev/null 2>&1 || ip link add lo_t{t['id']} type dummy",
            f"ip link set dev lo_t{t['id']} master {vrf} up",
            f"ip addr replace {routed_ip} dev lo_t{t['id']}",
            f"ip route replace default via {gw_ip} dev eth1.{vlan} table {tbl}",
        ]
    return "\n".join(cmds) + "\n"


def generate_clos(
    topo_filename: str,
    lab_name: str,
    mgmt_network: str,
    mgmt_prefix: str,
    frr_leaf_count: int,
    sonic_leaf_count: int,
    host_count: int,
    leaf_cpu: int | None = None,
) -> None:
    cfg_root = BASE_DIR / "configs" / lab_name
    bmp_host_ip = f"{mgmt_prefix}.1"
    total_leaves = frr_leaf_count + sonic_leaf_count

    # 1. Generate configs for 4 FRR spines
    for s in range(1, 5):
        sdir = cfg_root / f"spine{s}"
        write_file(sdir / "daemons", frr_daemons_content(enable_bmp=False))
        write_file(sdir / "vtysh.conf", frr_vtysh_conf())
        write_file(sdir / "frr.conf", spine_frr_conf(s, total_leaves))
        write_file(sdir / "setup.sh", spine_setup_script(s, total_leaves), executable=True)

    # 2. Generate configs for FRR leaves
    leaf_names = []
    for l in range(1, frr_leaf_count + 1):
        lname = f"leaf-frr{l}"
        leaf_names.append((lname, "frr", l))
        has_host = l <= host_count
        ldir = cfg_root / lname
        write_file(ldir / "daemons", frr_daemons_content(enable_bmp=True))
        write_file(ldir / "vtysh.conf", frr_vtysh_conf())
        write_file(ldir / "frr.conf", frr_leaf_conf(lname, l, bmp_host_ip, has_host=has_host, is_sonic=False))
        write_file(ldir / "setup.sh", frr_leaf_net_setup(lname, l, has_host=has_host), executable=True)

    # 3. Generate configs for SONiC-vs leaves
    for k in range(1, sonic_leaf_count + 1):
        leaf_idx = frr_leaf_count + k
        lname = f"leaf-sonic{k}"
        leaf_names.append((lname, "sonic", leaf_idx))
        has_host = leaf_idx <= host_count
        ldir = cfg_root / lname
        write_file(ldir / "config_db.json", json.dumps(sonic_config_db(lname, leaf_idx), indent=2) + "\n")
        write_file(ldir / "dpg-frr.conf", frr_leaf_conf(lname, leaf_idx, bmp_host_ip, has_host=has_host, is_sonic=True))
        write_file(ldir / "dpg-boot.sh", sonic_boot_script(), executable=True)

    # 4. Generate configs for hosts
    for h in range(1, host_count + 1):
        hdir = cfg_root / f"host{h}"
        write_file(hdir / "setup.sh", host_setup_script(h), executable=True)

    # 5. Build Containerlab YAML
    yaml_lines = [
        f"name: {lab_name}",
        "",
        "mgmt:",
        f"  network: {mgmt_network}",
        f"  ipv4-subnet: {mgmt_prefix}.0/24",
        "",
        "topology:",
        "  nodes:",
    ]

    # Spines
    for s in range(1, 5):
        sdir = cfg_root / f"spine{s}"
        yaml_lines += [
            f"    spine{s}:",
            "      kind: linux",
            f"      image: {FRR_IMAGE}",
            f"      mgmt-ipv4: {mgmt_prefix}.{100 + s}",
            "      binds:",
            f"        - {sdir}/daemons:/etc/frr/daemons:ro",
            f"        - {sdir}/vtysh.conf:/etc/frr/vtysh.conf:ro",
            f"        - {sdir}/frr.conf:/etc/frr/frr.conf:ro",
            f"        - {sdir}/setup.sh:/etc/frr/dpg-setup.sh:ro",
            "      exec:",
            "        - /etc/frr/dpg-setup.sh",
        ]

    # FRR leaves
    for l in range(1, frr_leaf_count + 1):
        lname = f"leaf-frr{l}"
        ldir = cfg_root / lname
        yaml_lines += [
            f"    {lname}:",
            "      kind: linux",
            f"      image: {FRR_IMAGE}",
            f"      mgmt-ipv4: {mgmt_prefix}.{110 + l}",
        ]
        if leaf_cpu is not None:
            yaml_lines.append(f"      cpu: {leaf_cpu}")
        yaml_lines += [
            "      binds:",
            f"        - {ldir}/daemons:/etc/frr/daemons:ro",
            f"        - {ldir}/vtysh.conf:/etc/frr/vtysh.conf:ro",
            f"        - {ldir}/frr.conf:/etc/frr/frr.conf:ro",
            f"        - {ldir}/setup.sh:/etc/frr/dpg-setup.sh:ro",
            "      exec:",
            "        - /etc/frr/dpg-setup.sh",
        ]

    # SONiC-vs leaves
    for k in range(1, sonic_leaf_count + 1):
        lname = f"leaf-sonic{k}"
        ldir = cfg_root / lname
        yaml_lines += [
            f"    {lname}:",
            "      kind: sonic-vs",
            f"      image: {SONIC_IMAGE}",
            f"      mgmt-ipv4: {mgmt_prefix}.{120 + k}",
        ]
        if leaf_cpu is not None:
            yaml_lines.append(f"      cpu: {leaf_cpu}")
        yaml_lines += [
            "      env:",
            '        BGPD_GRACEFUL_RESTART_ARG: ""',
            "      binds:",
            f"        - {BASE_DIR}/configs/sonic_common/supervisord.conf:/etc/supervisor/conf.d/supervisord.conf:ro",
            f"        - {BASE_DIR}/configs/sonic_common/redis.conf:/etc/redis/redis.conf:ro",
            f"        - {ldir}/config_db.json:/var/sonic/config_db.json:ro",
            f"        - {ldir}/dpg-frr.conf:/etc/sonic/dpg-frr.conf:ro",
            f"        - {ldir}/dpg-boot.sh:/etc/sonic/dpg-boot.sh:ro",
            "      exec:",
            "        - /etc/sonic/dpg-boot.sh",
        ]

    # Hosts
    for h in range(1, host_count + 1):
        hdir = cfg_root / f"host{h}"
        yaml_lines += [
            f"    host{h}:",
            "      kind: linux",
            f"      image: {HOST_IMAGE}",
            f"      mgmt-ipv4: {mgmt_prefix}.{130 + h}",
            "      binds:",
            f"        - {hdir}/setup.sh:/usr/local/bin/dpg-host-setup.sh:ro",
            "      exec:",
            "        - /usr/local/bin/dpg-host-setup.sh",
        ]

    # Links: full spine-leaf mesh + 1 host per leaf (up to host_count)
    yaml_lines += ["", "  links:"]
    for s in range(1, 5):
        for lname, _ltype, lidx in leaf_names:
            yaml_lines.append(f'    - endpoints: ["spine{s}:eth{lidx}", "{lname}:eth{s}"]')

    for h in range(1, host_count + 1):
        lname, _ltype, _lidx = leaf_names[h - 1]
        yaml_lines.append(f'    - endpoints: ["{lname}:eth5", "host{h}:eth1"]')

    write_file(BASE_DIR / topo_filename, "\n".join(yaml_lines) + "\n")
    print(f"Generated {BASE_DIR / topo_filename} ({4 + total_leaves + host_count} nodes, {4 * total_leaves + host_count} links)")


def main() -> None:
    generate_clos(
        topo_filename="het_clos.clab.yml",
        lab_name="het-clos",
        mgmt_network="clab-het-clos",
        mgmt_prefix="172.31.100",
        frr_leaf_count=4,
        sonic_leaf_count=4,
        host_count=8,
        leaf_cpu=None,
    )
    generate_clos(
        topo_filename="stress_clos.clab.yml",
        lab_name="stress-clos",
        mgmt_network="clab-stress-clos",
        mgmt_prefix="172.31.101",
        frr_leaf_count=4,
        sonic_leaf_count=4,
        host_count=8,
        leaf_cpu=2,
    )
    generate_clos(
        topo_filename="scale_clos.clab.yml",
        lab_name="scale-clos",
        mgmt_network="clab-scale-clos",
        mgmt_prefix="172.31.102",
        frr_leaf_count=12,
        sonic_leaf_count=0,
        host_count=8,
        leaf_cpu=None,
    )


if __name__ == "__main__":
    main()
