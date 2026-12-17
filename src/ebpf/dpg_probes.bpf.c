// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/*
 * DataPlaneGhost Zero-Hot-Path CO-RE BTF Control/Error-Path eBPF Probes.
 *
 * Strictly attaches ONLY to:
 *   1. Control-path BTF fexit trampolines on Linux FIB/FDB/Neighbor mutation
 *      handlers verifying ret == 0 (emitting ringbuf events only on ret != 0).
 *   2. Error-path tp_btf/kfree_skb filtered inside eBPF exclusively to
 *      forwarding/control drop reasons (NO_ROUTE, NEIGH_*, SOCKET_RCVBUFF, VXLAN_*).
 *
 * ZERO packet-forwarding hot-path hooks are present in this compilation unit.
 */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "dpg_ebpf_common.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, DPG_STAT_MAX);
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");

static __always_inline void bump_stat(__u32 idx)
{
    __u64 *cnt = bpf_map_lookup_elem(&stats, &idx);
    if (cnt)
        (*cnt)++;
}

static __always_inline __u32 read_net_inum(const struct net *net)
{
    if (!net)
        return 0;
    return BPF_CORE_READ(net, ns.inum);
}

static __always_inline __u32 read_skb_net_inum(const struct sk_buff *skb, __u32 *out_ifindex)
{
    if (!skb)
        return 0;

    struct net_device *dev = BPF_CORE_READ(skb, dev);
    if (dev) {
        if (out_ifindex)
            *out_ifindex = BPF_CORE_READ(dev, ifindex);
        struct net *dnet = BPF_CORE_READ(dev, nd_net.net);
        if (dnet)
            return read_net_inum(dnet);
    }

    struct sock *sk = BPF_CORE_READ(skb, sk);
    if (sk) {
        struct net *snet = BPF_CORE_READ(sk, __sk_common.skc_net.net);
        if (snet)
            return read_net_inum(snet);
    }

    return 0;
}

static __always_inline void emit_event(
    __u32 event_kind,
    __u32 func_id,
    __s32 ret_or_reason,
    __u32 ns_inum,
    __u32 table_id,
    __u32 dst_v4,
    __u8 prefix_len,
    __u32 ifindex)
{
    struct dpg_ebpf_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        bump_stat(DPG_STAT_RINGBUF_DROPPED);
        return;
    }

    e->ts_ns = bpf_ktime_get_ns();
    e->ns_inum = ns_inum;
    e->pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    e->event_kind = event_kind;
    e->func_id = func_id;
    e->ret_or_reason = ret_or_reason;
    e->table_id = table_id;
    e->dst_v4 = dst_v4;
    e->ifindex = ifindex;
    e->prefix_len = prefix_len;
    e->pad[0] = 0;
    e->pad[1] = 0;
    e->pad[2] = 0;

    bpf_ringbuf_submit(e, 0);
}

/* 1. Control-path BTF fexit: IPv4 FIB table insert */
SEC("fexit/fib_table_insert")
int BPF_PROG(dpg_fexit_fib_insert,
             struct net *net,
             struct fib_table *tb,
             struct fib_config *cfg,
             struct netlink_ext_ack *extack,
             int ret)
{
    bump_stat(DPG_STAT_FIB_INSERT_CALLS);
    if (ret == 0)
        return 0;

    bump_stat(DPG_STAT_FEXIT_ERRORS);
    __u32 table_id = tb ? BPF_CORE_READ(tb, tb_id) : (cfg ? BPF_CORE_READ(cfg, fc_table) : 0);
    __u32 dst_v4 = cfg ? (__u32)BPF_CORE_READ(cfg, fc_dst) : 0;
    __u8 plen = cfg ? BPF_CORE_READ(cfg, fc_dst_len) : 0;
    __u32 oif = cfg ? (__u32)BPF_CORE_READ(cfg, fc_oif) : 0;

    emit_event(DPG_EVT_FEXIT_ERR, DPG_FUNC_FIB_TABLE_INSERT, ret,
               read_net_inum(net), table_id, dst_v4, plen, oif);
    return 0;
}

/* 2. Control-path BTF fexit: IPv4 FIB table delete */
SEC("fexit/fib_table_delete")
int BPF_PROG(dpg_fexit_fib_delete,
             struct net *net,
             struct fib_table *tb,
             struct fib_config *cfg,
             struct netlink_ext_ack *extack,
             int ret)
{
    bump_stat(DPG_STAT_FIB_DELETE_CALLS);
    if (ret == 0)
        return 0;

    bump_stat(DPG_STAT_FEXIT_ERRORS);
    __u32 table_id = tb ? BPF_CORE_READ(tb, tb_id) : (cfg ? BPF_CORE_READ(cfg, fc_table) : 0);
    __u32 dst_v4 = cfg ? (__u32)BPF_CORE_READ(cfg, fc_dst) : 0;
    __u8 plen = cfg ? BPF_CORE_READ(cfg, fc_dst_len) : 0;
    __u32 oif = cfg ? (__u32)BPF_CORE_READ(cfg, fc_oif) : 0;

    emit_event(DPG_EVT_FEXIT_ERR, DPG_FUNC_FIB_TABLE_DELETE, ret,
               read_net_inum(net), table_id, dst_v4, plen, oif);
    return 0;
}

/* 3. Control-path BTF fexit: Bridge/VXLAN FDB add via RTNETLINK */
SEC("fexit/rtnl_fdb_add")
int BPF_PROG(dpg_fexit_fdb_add,
             struct sk_buff *skb,
             struct nlmsghdr *nlh,
             struct netlink_ext_ack *extack,
             int ret)
{
    bump_stat(DPG_STAT_FDB_ADD_CALLS);
    if (ret == 0)
        return 0;

    bump_stat(DPG_STAT_FEXIT_ERRORS);
    __u32 ifindex = 0;
    __u32 ns_inum = read_skb_net_inum(skb, &ifindex);
    emit_event(DPG_EVT_FEXIT_ERR, DPG_FUNC_RTNL_FDB_ADD, ret,
               ns_inum, 0, 0, 0, ifindex);
    return 0;
}

/* 4. Control-path BTF fexit: Bridge/VXLAN FDB delete via RTNETLINK */
SEC("fexit/rtnl_fdb_del")
int BPF_PROG(dpg_fexit_fdb_del,
             struct sk_buff *skb,
             struct nlmsghdr *nlh,
             struct netlink_ext_ack *extack,
             int ret)
{
    bump_stat(DPG_STAT_FDB_DEL_CALLS);
    if (ret == 0)
        return 0;

    bump_stat(DPG_STAT_FEXIT_ERRORS);
    __u32 ifindex = 0;
    __u32 ns_inum = read_skb_net_inum(skb, &ifindex);
    emit_event(DPG_EVT_FEXIT_ERR, DPG_FUNC_RTNL_FDB_DEL, ret,
               ns_inum, 0, 0, 0, ifindex);
    return 0;
}

/* 5. Control-path BTF fexit: Neighbor table update */
SEC("fexit/neigh_update")
int BPF_PROG(dpg_fexit_neigh_update,
             struct neighbour *neigh,
             const u8 *lladdr,
             u8 new_state,
             u32 flags,
             u32 nlmsg_pid,
             int ret)
{
    bump_stat(DPG_STAT_NEIGH_UPDATE_CALLS);
    if (ret == 0)
        return 0;

    bump_stat(DPG_STAT_FEXIT_ERRORS);
    __u32 ifindex = 0;
    __u32 ns_inum = 0;
    if (neigh) {
        struct net_device *dev = BPF_CORE_READ(neigh, dev);
        if (dev) {
            ifindex = BPF_CORE_READ(dev, ifindex);
            ns_inum = read_net_inum(BPF_CORE_READ(dev, nd_net.net));
        }
    }
    emit_event(DPG_EVT_FEXIT_ERR, DPG_FUNC_NEIGH_UPDATE, ret,
               ns_inum, 0, 0, 0, ifindex);
    return 0;
}

/* 6. Error-path BTF tracepoint: kfree_skb filtered strictly to forwarding/control drops */
SEC("tp_btf/kfree_skb")
int BPF_PROG(dpg_tp_kfree_skb,
             struct sk_buff *skb,
             void *location,
             enum skb_drop_reason reason,
             struct sock *rx_sk)
{
    switch (reason) {
    case SKB_DROP_REASON_SOCKET_RCVBUFF:
    case SKB_DROP_REASON_IP_OUTNOROUTES:
    case SKB_DROP_REASON_IP_INNOROUTES:
    case SKB_DROP_REASON_NEIGH_CREATEFAIL:
    case SKB_DROP_REASON_NEIGH_FAILED:
    case SKB_DROP_REASON_NEIGH_QUEUEFULL:
    case SKB_DROP_REASON_NEIGH_DEAD:
    case SKB_DROP_REASON_NEIGH_HH_FILLFAIL:
    case SKB_DROP_REASON_VXLAN_INVALID_HDR:
    case SKB_DROP_REASON_VXLAN_VNI_NOT_FOUND:
    case SKB_DROP_REASON_VXLAN_ENTRY_EXISTS:
    case SKB_DROP_REASON_TUNNEL_TXINFO:
        break;
    default:
        return 0;
    }

    bump_stat(DPG_STAT_KFREE_MATCHED);
    __u32 ifindex = 0;
    __u32 ns_inum = read_skb_net_inum(skb, &ifindex);
    if (ns_inum == 0 && rx_sk) {
        struct net *rnet = BPF_CORE_READ(rx_sk, __sk_common.skc_net.net);
        ns_inum = read_net_inum(rnet);
    }

    emit_event(DPG_EVT_KFREE_SKB, DPG_FUNC_KFREE_SKB, (__s32)reason,
               ns_inum, 0, 0, 0, ifindex);
    return 0;
}
