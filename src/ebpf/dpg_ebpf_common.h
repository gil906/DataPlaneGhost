/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
/* Shared ring-buffer event and counter definitions for DataPlaneGhost eBPF side-channel. */

#ifndef __DPG_EBPF_COMMON_H__
#define __DPG_EBPF_COMMON_H__

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

enum dpg_event_kind {
    DPG_EVT_FEXIT_ERR = 1,
    DPG_EVT_KFREE_SKB = 2,
};

enum dpg_func_id {
    DPG_FUNC_NONE = 0,
    DPG_FUNC_FIB_TABLE_INSERT = 1,
    DPG_FUNC_FIB_TABLE_DELETE = 2,
    DPG_FUNC_RTNL_FDB_ADD = 3,
    DPG_FUNC_RTNL_FDB_DEL = 4,
    DPG_FUNC_NEIGH_UPDATE = 5,
    DPG_FUNC_KFREE_SKB = 6,
};

enum dpg_stat_idx {
    DPG_STAT_FIB_INSERT_CALLS = 0,
    DPG_STAT_FIB_DELETE_CALLS = 1,
    DPG_STAT_FDB_ADD_CALLS = 2,
    DPG_STAT_FDB_DEL_CALLS = 3,
    DPG_STAT_NEIGH_UPDATE_CALLS = 4,
    DPG_STAT_FEXIT_ERRORS = 5,
    DPG_STAT_KFREE_MATCHED = 6,
    DPG_STAT_RINGBUF_DROPPED = 7,
    DPG_STAT_MAX = 8,
};

struct dpg_ebpf_event {
    __u64 ts_ns;          /* bpf_ktime_get_ns() -> CLOCK_MONOTONIC */
    __u32 ns_inum;        /* target network namespace inode number */
    __u32 pid;            /* userspace caller tgid */
    __u32 event_kind;     /* enum dpg_event_kind */
    __u32 func_id;        /* enum dpg_func_id */
    __s32 ret_or_reason;  /* negative errno for fexit, enum skb_drop_reason for kfree_skb */
    __u32 table_id;       /* FIB table ID (VRF table) when available */
    __u32 dst_v4;         /* IPv4 destination (network byte order) when available */
    __u32 ifindex;        /* net_device ifindex when available */
    __u8  prefix_len;     /* route prefix length when available */
    __u8  pad[3];
};

#endif /* __DPG_EBPF_COMMON_H__ */
