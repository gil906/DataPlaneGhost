/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
/*
 * DataPlaneGhost CO-RE libbpf Userspace Side-Channel Loader.
 *
 * Loads dpg_probes.bpf.o, attaches strictly control-path BTF fexit trampolines
 * and error-path tp_btf/kfree_skb, streams CLOCK_MONOTONIC NDJSON events from
 * the BPF ring buffer, and exits cleanly on SIGINT/SIGTERM or --duration.
 */

#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "dpg_ebpf_common.h"

static volatile sig_atomic_t g_stop = 0;
static FILE *g_out = NULL;
static unsigned long long g_emitted = 0;

static void on_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

static const char *func_name(__u32 func_id)
{
    switch (func_id) {
    case DPG_FUNC_FIB_TABLE_INSERT: return "fib_table_insert";
    case DPG_FUNC_FIB_TABLE_DELETE: return "fib_table_delete";
    case DPG_FUNC_RTNL_FDB_ADD:     return "rtnl_fdb_add";
    case DPG_FUNC_RTNL_FDB_DEL:     return "rtnl_fdb_del";
    case DPG_FUNC_NEIGH_UPDATE:     return "neigh_update";
    case DPG_FUNC_KFREE_SKB:        return "kfree_skb";
    default:                        return "unknown";
    }
}

static const char *drop_reason_name(__s32 reason)
{
    switch (reason) {
    case 6:   return "SOCKET_RCVBUFF";
    case 54:  return "IP_OUTNOROUTES";
    case 57:  return "NEIGH_CREATEFAIL";
    case 58:  return "NEIGH_FAILED";
    case 59:  return "NEIGH_QUEUEFULL";
    case 60:  return "NEIGH_DEAD";
    case 61:  return "NEIGH_HH_FILLFAIL";
    case 90:  return "IP_INNOROUTES";
    case 112: return "VXLAN_INVALID_HDR";
    case 113: return "VXLAN_VNI_NOT_FOUND";
    case 115: return "VXLAN_ENTRY_EXISTS";
    case 118: return "TUNNEL_TXINFO";
    default:  return "OTHER";
    }
}

static int handle_ringbuf_event(void *ctx, void *data, size_t data_sz)
{
    (void)ctx;
    if (data_sz < sizeof(struct dpg_ebpf_event))
        return 0;

    const struct dpg_ebpf_event *e = (const struct dpg_ebpf_event *)data;
    char ip_buf[INET_ADDRSTRLEN] = "0.0.0.0";
    if (e->dst_v4 != 0) {
        struct in_addr addr = { .s_addr = e->dst_v4 };
        inet_ntop(AF_INET, &addr, ip_buf, sizeof(ip_buf));
    }

    const char *kind_str = (e->event_kind == DPG_EVT_FEXIT_ERR) ? "fexit_err" : "kfree_skb";
    if (e->event_kind == DPG_EVT_KFREE_SKB) {
        fprintf(g_out,
                "{\"ts_ns\":%llu,\"event_kind\":\"%s\",\"func\":\"%s\","
                "\"reason_code\":%d,\"reason\":\"%s\",\"ns_inum\":%u,"
                "\"ifindex\":%u,\"pid\":%u}\n",
                (unsigned long long)e->ts_ns,
                kind_str,
                func_name(e->func_id),
                e->ret_or_reason,
                drop_reason_name(e->ret_or_reason),
                e->ns_inum,
                e->ifindex,
                e->pid);
    } else {
        fprintf(g_out,
                "{\"ts_ns\":%llu,\"event_kind\":\"%s\",\"func\":\"%s\","
                "\"ret\":%d,\"ns_inum\":%u,\"table_id\":%u,"
                "\"dst\":\"%s\",\"prefix_len\":%u,\"ifindex\":%u,\"pid\":%u}\n",
                (unsigned long long)e->ts_ns,
                kind_str,
                func_name(e->func_id),
                e->ret_or_reason,
                e->ns_inum,
                e->table_id,
                ip_buf,
                (unsigned int)e->prefix_len,
                e->ifindex,
                e->pid);
    }
    fflush(g_out);
    g_emitted++;
    return 0;
}

static void print_stats(int stats_fd)
{
    int ncpus = libbpf_num_possible_cpus();
    if (ncpus <= 0)
        return;

    __u64 *vals = calloc((size_t)ncpus, sizeof(__u64));
    if (!vals)
        return;

    __u64 totals[DPG_STAT_MAX] = {0};
    for (__u32 k = 0; k < DPG_STAT_MAX; k++) {
        memset(vals, 0, (size_t)ncpus * sizeof(__u64));
        if (bpf_map_lookup_elem(stats_fd, &k, vals) == 0) {
            for (int c = 0; c < ncpus; c++)
                totals[k] += vals[c];
        }
    }
    free(vals);

    fprintf(stderr,
            "{\"dpg_ebpf_stats\":{\"fib_insert_calls\":%llu,\"fib_delete_calls\":%llu,"
            "\"fdb_add_calls\":%llu,\"fdb_del_calls\":%llu,\"neigh_update_calls\":%llu,"
            "\"fexit_errors\":%llu,\"kfree_matched\":%llu,\"ringbuf_dropped\":%llu,"
            "\"events_emitted\":%llu}}\n",
            (unsigned long long)totals[DPG_STAT_FIB_INSERT_CALLS],
            (unsigned long long)totals[DPG_STAT_FIB_DELETE_CALLS],
            (unsigned long long)totals[DPG_STAT_FDB_ADD_CALLS],
            (unsigned long long)totals[DPG_STAT_FDB_DEL_CALLS],
            (unsigned long long)totals[DPG_STAT_NEIGH_UPDATE_CALLS],
            (unsigned long long)totals[DPG_STAT_FEXIT_ERRORS],
            (unsigned long long)totals[DPG_STAT_KFREE_MATCHED],
            (unsigned long long)totals[DPG_STAT_RINGBUF_DROPPED],
            g_emitted);
}

static uint64_t monotonic_sec_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
}

int main(int argc, char **argv)
{
    const char *obj_path = "dpg_probes.bpf.o";
    const char *out_path = NULL;
    double duration_sec = 0.0;

    static const struct option long_opts[] = {
        { "obj",      required_argument, NULL, 'o' },
        { "out",      required_argument, NULL, 'w' },
        { "duration", required_argument, NULL, 'd' },
        { NULL,       0,                 NULL,  0  }
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "o:w:d:", long_opts, NULL)) != -1) {
        switch (opt) {
        case 'o': obj_path = optarg; break;
        case 'w': out_path = optarg; break;
        case 'd': duration_sec = atof(optarg); break;
        default:
            fprintf(stderr, "Usage: %s [--obj path] [--out ndjson] [--duration sec]\n", argv[0]);
            return 2;
        }
    }

    if (out_path && strcmp(out_path, "-") != 0) {
        g_out = fopen(out_path, "a");
        if (!g_out) {
            perror("fopen --out");
            return 1;
        }
    } else {
        g_out = stdout;
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    libbpf_set_strict_mode(LIBBPF_STRICT_ALL);

    struct bpf_object *obj = bpf_object__open_file(obj_path, NULL);
    long err = libbpf_get_error(obj);
    if (err) {
        fprintf(stderr, "Failed to open BPF object %s: %ld\n", obj_path, err);
        return 1;
    }

    if (bpf_object__load(obj) != 0) {
        fprintf(stderr, "Failed to load BPF object %s: %s\n", obj_path, strerror(errno));
        bpf_object__close(obj);
        return 1;
    }

    struct bpf_link *links[16];
    int nlinks = 0;
    struct bpf_program *prog;
    bpf_object__for_each_program(prog, obj) {
        struct bpf_link *lnk = bpf_program__attach(prog);
        if (libbpf_get_error(lnk)) {
            fprintf(stderr, "Failed to attach program %s: %s\n",
                    bpf_program__name(prog), strerror(errno));
            for (int i = 0; i < nlinks; i++)
                bpf_link__destroy(links[i]);
            bpf_object__close(obj);
            return 1;
        }
        if (nlinks < 16)
            links[nlinks++] = lnk;
    }

    int rb_fd = bpf_object__find_map_fd_by_name(obj, "events");
    int stats_fd = bpf_object__find_map_fd_by_name(obj, "stats");
    if (rb_fd < 0 || stats_fd < 0) {
        fprintf(stderr, "Missing required BPF maps (events/stats)\n");
        for (int i = 0; i < nlinks; i++)
            bpf_link__destroy(links[i]);
        bpf_object__close(obj);
        return 1;
    }

    struct ring_buffer *rb = ring_buffer__new(rb_fd, handle_ringbuf_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "Failed to create ring buffer consumer\n");
        for (int i = 0; i < nlinks; i++)
            bpf_link__destroy(links[i]);
        bpf_object__close(obj);
        return 1;
    }

    fprintf(stderr, "dpg_ebpf_loader: attached %d control/error-path programs from %s\n",
            nlinks, obj_path);
    fflush(stderr);

    uint64_t end_ms = duration_sec > 0.0 ? monotonic_sec_ms() + (uint64_t)(duration_sec * 1000.0) : 0;
    while (!g_stop) {
        int rc = ring_buffer__poll(rb, 100);
        if (rc < 0 && rc != -EINTR) {
            fprintf(stderr, "ring_buffer__poll error: %d\n", rc);
            break;
        }
        if (end_ms > 0 && monotonic_sec_ms() >= end_ms)
            break;
    }

    print_stats(stats_fd);

    ring_buffer__free(rb);
    for (int i = 0; i < nlinks; i++)
        bpf_link__destroy(links[i]);
    bpf_object__close(obj);
    if (g_out && g_out != stdout)
        fclose(g_out);
    return 0;
}
