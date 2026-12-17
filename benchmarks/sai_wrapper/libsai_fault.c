/*
 * DataPlaneGhost (IEEE TNSM T23) — Authentic LD_PRELOAD SAI Fault Wrapper
 *
 * Intercepts sai_api_query() exported by SONiC's libsaivs.so.0 inside syncd
 * without modifying syncd or orchagent binaries. When a runtime trigger file
 * (DPG_SAI_FAULT_CFG, default /var/run/dpg_sai_fault.cfg) is present and
 * enabled, matching route, FDB, or ECMP next-hop-group-member creation calls
 * return genuine SAI_STATUS_TABLE_FULL (-13) or
 * SAI_STATUS_INSUFFICIENT_RESOURCES (-4) directly across the SAI boundary.
 *
 * ABI-verified against SONiC 202611 (Debian 12, GLIBC 2.36) libsaimetadata.so.0
 * and libsaivs.so.0:
 *   sizeof(sai_ip_prefix_t)  == 36
 *   sizeof(sai_route_entry_t)== 56
 *   sizeof(sai_fdb_entry_t)  == 24
 *   SAI_API_FDB              == 3
 *   SAI_API_ROUTE            == 6
 *   SAI_API_NEXT_HOP_GROUP   == 8
 *   SAI_STATUS_SUCCESS       == 0
 *   SAI_STATUS_FAILURE       == -1
 *   SAI_STATUS_NO_MEMORY     == -3
 *   SAI_STATUS_INSUFFICIENT_RESOURCES == -4
 *   SAI_STATUS_TABLE_FULL    == -13
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

/* ---- Verified SAI types & constants (OpenComputeProject SAI / SONiC 202611) ---- */

typedef int32_t  sai_status_t;
typedef uint64_t sai_object_id_t;
typedef uint32_t sai_ip4_t;
typedef uint8_t  sai_ip6_t[16];
typedef uint8_t  sai_mac_t[6];

#define SAI_STATUS_SUCCESS                 ((sai_status_t)0)
#define SAI_STATUS_FAILURE                 ((sai_status_t)-1)
#define SAI_STATUS_NO_MEMORY               ((sai_status_t)-3)
#define SAI_STATUS_INSUFFICIENT_RESOURCES  ((sai_status_t)-4)
#define SAI_STATUS_TABLE_FULL              ((sai_status_t)-13)

#define SAI_API_FDB                        3
#define SAI_API_ROUTE                      6
#define SAI_API_NEXT_HOP_GROUP             8

#define SAI_IP_ADDR_FAMILY_IPV4            0
#define SAI_IP_ADDR_FAMILY_IPV6            1

typedef union _sai_ip_addr_t {
    sai_ip4_t ip4;
    sai_ip6_t ip6;
} sai_ip_addr_t;

typedef struct _sai_ip_prefix_t {
    int32_t       addr_family;
    sai_ip_addr_t addr;
    sai_ip_addr_t mask;
} sai_ip_prefix_t;

typedef struct _sai_route_entry_t {
    sai_object_id_t switch_id;
    sai_object_id_t vr_id;
    sai_ip_prefix_t destination;
} sai_route_entry_t;

typedef struct _sai_fdb_entry_t {
    sai_object_id_t switch_id;
    sai_mac_t       mac_address;
    sai_object_id_t bv_id;
} sai_fdb_entry_t;

_Static_assert(sizeof(sai_ip_prefix_t) == 36, "sai_ip_prefix_t ABI mismatch");
_Static_assert(sizeof(sai_route_entry_t) == 56, "sai_route_entry_t ABI mismatch");
_Static_assert(sizeof(sai_fdb_entry_t) == 24, "sai_fdb_entry_t ABI mismatch");

/* Opaque attribute pointer — forwarded unmodified to libsaivs */
typedef struct _sai_attribute_t sai_attribute_t;
typedef int32_t sai_bulk_op_error_mode_t;

#define SAI_BULK_OP_ERROR_MODE_STOP_ON_ERROR    0
#define SAI_BULK_OP_ERROR_MODE_IGNORE_ERROR     1

/* ---- SAI API function pointer types ---- */

typedef sai_status_t (*sai_api_query_fn)(int32_t api, void **api_method_table);

typedef sai_status_t (*sai_create_route_entry_fn)(
    const sai_route_entry_t *route_entry,
    uint32_t attr_count,
    const sai_attribute_t *attr_list);

typedef sai_status_t (*sai_bulk_create_route_entry_fn)(
    uint32_t object_count,
    const sai_route_entry_t *route_entry,
    const uint32_t *attr_count,
    const sai_attribute_t **attr_list,
    sai_bulk_op_error_mode_t mode,
    sai_status_t *object_statuses);

typedef struct _sai_route_api_t {
    sai_create_route_entry_fn      create_route_entry;
    void                          *remove_route_entry;
    void                          *set_route_entry_attribute;
    void                          *get_route_entry_attribute;
    sai_bulk_create_route_entry_fn create_route_entries;
    void                          *remove_route_entries;
    void                          *set_route_entries_attribute;
    void                          *get_route_entries_attribute;
} sai_route_api_t;

typedef sai_status_t (*sai_create_fdb_entry_fn)(
    const sai_fdb_entry_t *fdb_entry,
    uint32_t attr_count,
    const sai_attribute_t *attr_list);

typedef sai_status_t (*sai_bulk_create_fdb_entry_fn)(
    uint32_t object_count,
    const sai_fdb_entry_t *fdb_entry,
    const uint32_t *attr_count,
    const sai_attribute_t **attr_list,
    sai_bulk_op_error_mode_t mode,
    sai_status_t *object_statuses);

typedef struct _sai_fdb_api_t {
    sai_create_fdb_entry_fn      create_fdb_entry;
    void                        *remove_fdb_entry;
    void                        *set_fdb_entry_attribute;
    void                        *get_fdb_entry_attribute;
    void                        *flush_fdb_entries;
    sai_bulk_create_fdb_entry_fn create_fdb_entries;
    void                        *remove_fdb_entries;
    void                        *set_fdb_entries_attribute;
    void                        *get_fdb_entries_attribute;
} sai_fdb_api_t;

typedef sai_status_t (*sai_create_nhg_member_fn)(
    sai_object_id_t *next_hop_group_member_id,
    sai_object_id_t switch_id,
    uint32_t attr_count,
    const sai_attribute_t *attr_list);

typedef sai_status_t (*sai_bulk_object_create_fn)(
    sai_object_id_t switch_id,
    uint32_t object_count,
    const uint32_t *attr_count,
    const sai_attribute_t **attr_list,
    sai_bulk_op_error_mode_t mode,
    sai_object_id_t *object_id,
    sai_status_t *object_statuses);

typedef struct _sai_next_hop_group_api_t {
    void                      *create_next_hop_group;
    void                      *remove_next_hop_group;
    void                      *set_next_hop_group_attribute;
    void                      *get_next_hop_group_attribute;
    sai_create_nhg_member_fn   create_next_hop_group_member;
    void                      *remove_next_hop_group_member;
    void                      *set_next_hop_group_member_attribute;
    void                      *get_next_hop_group_member_attribute;
    sai_bulk_object_create_fn  create_next_hop_group_members;
    void                      *remove_next_hop_group_members;
    void                      *create_next_hop_group_map;
    void                      *remove_next_hop_group_map;
    void                      *set_next_hop_group_map_attribute;
    void                      *get_next_hop_group_map_attribute;
    void                      *set_next_hop_group_members_attribute;
    void                      *get_next_hop_group_members_attribute;
    void                      *create_next_hop_groups;
    void                      *remove_next_hop_groups;
    void                      *set_next_hop_groups_attribute;
    void                      *get_next_hop_groups_attribute;
} sai_next_hop_group_api_t;

/* ---- Runtime fault configuration & thread-safe state ---- */

#define DEFAULT_CFG_PATH  "/var/run/dpg_sai_fault.cfg"
#define FALLBACK_CFG_PATH "/tmp/dpg_sai_fault.cfg"
#define DEFAULT_LOG_PATH  "/var/run/dpg_sai_fault.log"

typedef struct {
    int          enabled;
    sai_status_t status_code;
    char         target_api[16];  /* "route", "fdb", "nhg", "all" */
    char         prefix[64];      /* e.g. "10.201.99.0/24" or "*" */
    char         mac[32];         /* e.g. "aa:bb:cc:dd:ee:ff" or "*" */
    uint64_t     trigger_after;
    uint64_t     max_faults;
    char         log_path[256];
} dpg_fault_cfg_t;

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static sai_api_query_fn g_real_sai_api_query = NULL;

static sai_route_api_t          g_real_route_api;
static sai_route_api_t          g_wrap_route_api;
static int                      g_route_wrapped = 0;

static sai_fdb_api_t            g_real_fdb_api;
static sai_fdb_api_t            g_wrap_fdb_api;
static int                      g_fdb_wrapped = 0;

static sai_next_hop_group_api_t g_real_nhg_api;
static sai_next_hop_group_api_t g_wrap_nhg_api;
static int                      g_nhg_wrapped = 0;

static time_t   g_cfg_mtime_sec  = 0;
static long     g_cfg_mtime_nsec = 0;
static ino_t    g_cfg_ino        = 0;
static off_t    g_cfg_size       = -1;
static uint64_t g_match_count    = 0;
static uint64_t g_fault_count    = 0;
static dpg_fault_cfg_t g_cfg;

static uint64_t monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static const char *cfg_path(void) {
    const char *p = getenv("DPG_SAI_FAULT_CFG");
    if (p && p[0] != '\0') return p;
    struct stat st;
    if (stat(DEFAULT_CFG_PATH, &st) == 0) return DEFAULT_CFG_PATH;
    if (stat(FALLBACK_CFG_PATH, &st) == 0) return FALLBACK_CFG_PATH;
    return DEFAULT_CFG_PATH;
}

static int parse_int_simple(const char *s, long *out) {
    if (!s || !*s) return 0;
    int neg = 0;
    if (*s == '-') { neg = 1; s++; }
    else if (*s == '+') { s++; }
    if (*s < '0' || *s > '9') return 0;
    long v = 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10 + (*s - '0');
        s++;
    }
    *out = neg ? -v : v;
    return 1;
}

static sai_status_t parse_status(const char *v) {
    if (!v || !*v) return SAI_STATUS_TABLE_FULL;
    if (strcmp(v, "SAI_STATUS_TABLE_FULL") == 0) return SAI_STATUS_TABLE_FULL;
    if (strcmp(v, "SAI_STATUS_INSUFFICIENT_RESOURCES") == 0) return SAI_STATUS_INSUFFICIENT_RESOURCES;
    if (strcmp(v, "SAI_STATUS_NO_MEMORY") == 0) return SAI_STATUS_NO_MEMORY;
    if (strcmp(v, "SAI_STATUS_FAILURE") == 0) return SAI_STATUS_FAILURE;
    long num = 0;
    if (parse_int_simple(v, &num)) return (sai_status_t)num;
    return SAI_STATUS_TABLE_FULL;
}

static const char *status_name(sai_status_t st) {
    switch (st) {
        case SAI_STATUS_SUCCESS:                return "SAI_STATUS_SUCCESS";
        case SAI_STATUS_FAILURE:                return "SAI_STATUS_FAILURE";
        case SAI_STATUS_NO_MEMORY:              return "SAI_STATUS_NO_MEMORY";
        case SAI_STATUS_INSUFFICIENT_RESOURCES: return "SAI_STATUS_INSUFFICIENT_RESOURCES";
        case SAI_STATUS_TABLE_FULL:             return "SAI_STATUS_TABLE_FULL";
        default:                                return "SAI_STATUS_CUSTOM";
    }
}

static void trim_eol(char *s) {
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' ' || s[n - 1] == '\t')) {
        s[--n] = '\0';
    }
}

static void to_lower_copy(char *dst, size_t dst_sz, const char *src) {
    size_t i = 0;
    for (; src && src[i] && i + 1 < dst_sz; i++) {
        char c = src[i];
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        dst[i] = c;
    }
    dst[i] = '\0';
}

/* Must be called with g_mu held. Returns 1 if fault injection is currently enabled. */
static int reload_cfg_locked(void) {
    const char *path = cfg_path();
    struct stat st;
    if (stat(path, &st) != 0) {
        g_cfg.enabled = 0;
        g_cfg_mtime_sec = 0;
        g_cfg_mtime_nsec = 0;
        g_cfg_ino = 0;
        g_cfg_size = -1;
        return 0;
    }
    if (st.st_mtim.tv_sec == g_cfg_mtime_sec &&
        st.st_mtim.tv_nsec == g_cfg_mtime_nsec &&
        st.st_ino == g_cfg_ino &&
        st.st_size == g_cfg_size) {
        return g_cfg.enabled;
    }

    memset(&g_cfg, 0, sizeof(g_cfg));
    g_cfg.status_code = SAI_STATUS_TABLE_FULL;
    strncpy(g_cfg.target_api, "route", sizeof(g_cfg.target_api) - 1);
    strncpy(g_cfg.prefix, "*", sizeof(g_cfg.prefix) - 1);
    strncpy(g_cfg.mac, "*", sizeof(g_cfg.mac) - 1);
    strncpy(g_cfg.log_path, DEFAULT_LOG_PATH, sizeof(g_cfg.log_path) - 1);

    FILE *fp = fopen(path, "r");
    if (!fp) {
        g_cfg.enabled = 0;
        return 0;
    }

    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        trim_eol(line);
        if (line[0] == '\0' || line[0] == '#') continue;
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        const char *k = line;
        const char *v = eq + 1;
        long num = 0;
        if (strcmp(k, "enabled") == 0) {
            if (parse_int_simple(v, &num)) g_cfg.enabled = (num != 0);
        } else if (strcmp(k, "status") == 0) {
            g_cfg.status_code = parse_status(v);
        } else if (strcmp(k, "target_api") == 0) {
            to_lower_copy(g_cfg.target_api, sizeof(g_cfg.target_api), v);
        } else if (strcmp(k, "prefix") == 0) {
            to_lower_copy(g_cfg.prefix, sizeof(g_cfg.prefix), v);
        } else if (strcmp(k, "mac") == 0) {
            to_lower_copy(g_cfg.mac, sizeof(g_cfg.mac), v);
        } else if (strcmp(k, "trigger_after") == 0) {
            if (parse_int_simple(v, &num) && num >= 0) g_cfg.trigger_after = (uint64_t)num;
        } else if (strcmp(k, "max_faults") == 0) {
            if (parse_int_simple(v, &num) && num >= 0) g_cfg.max_faults = (uint64_t)num;
        } else if (strcmp(k, "log_path") == 0 && v[0] != '\0') {
            strncpy(g_cfg.log_path, v, sizeof(g_cfg.log_path) - 1);
        }
    }
    fclose(fp);

    /* Reset counters whenever config file changes */
    g_match_count = 0;
    g_fault_count = 0;
    g_cfg_mtime_sec = st.st_mtim.tv_sec;
    g_cfg_mtime_nsec = st.st_mtim.tv_nsec;
    g_cfg_ino = st.st_ino;
    g_cfg_size = st.st_size;
    return g_cfg.enabled;
}

static void log_fault_locked(const char *api_name, const char *key_str, sai_status_t st) {
    if (!g_cfg.log_path[0]) return;
    FILE *fp = fopen(g_cfg.log_path, "a");
    if (!fp) return;
    fprintf(fp,
            "{\"ts_ns\":%llu,\"api\":\"%s\",\"key\":\"%s\",\"status\":%d,\"status_name\":\"%s\",\"fault_seq\":%llu}\n",
            (unsigned long long)monotonic_ns(),
            api_name,
            key_str ? key_str : "",
            (int)st,
            status_name(st),
            (unsigned long long)g_fault_count);
    fclose(fp);
}

static void format_route_prefix(const sai_route_entry_t *re, char *out, size_t out_sz) {
    if (!re) {
        snprintf(out, out_sz, "<null>");
        return;
    }
    if (re->destination.addr_family == SAI_IP_ADDR_FAMILY_IPV4) {
        char ipbuf[INET_ADDRSTRLEN] = {0};
        struct in_addr a;
        a.s_addr = re->destination.addr.ip4;
        inet_ntop(AF_INET, &a, ipbuf, sizeof(ipbuf));
        uint32_t m = ntohl(re->destination.mask.ip4);
        int plen = 0;
        while (m & 0x80000000U) {
            plen++;
            m <<= 1;
        }
        snprintf(out, out_sz, "%s/%d", ipbuf, plen);
    } else {
        char ipbuf[INET6_ADDRSTRLEN] = {0};
        inet_ntop(AF_INET6, re->destination.addr.ip6, ipbuf, sizeof(ipbuf));
        int plen = 0;
        for (int i = 0; i < 16; i++) {
            uint8_t b = re->destination.mask.ip6[i];
            for (int bit = 7; bit >= 0; bit--) {
                if (b & (1U << bit)) plen++;
                else goto done6;
            }
        }
done6:
        snprintf(out, out_sz, "%s/%d", ipbuf, plen);
    }
}

static void format_fdb_mac(const sai_fdb_entry_t *fe, char *out, size_t out_sz) {
    if (!fe) {
        snprintf(out, out_sz, "<null>");
        return;
    }
    snprintf(out, out_sz, "%02x:%02x:%02x:%02x:%02x:%02x",
             fe->mac_address[0], fe->mac_address[1], fe->mac_address[2],
             fe->mac_address[3], fe->mac_address[4], fe->mac_address[5]);
}

static int api_selected(const char *wanted) {
    return (strcmp(g_cfg.target_api, "all") == 0 || strcmp(g_cfg.target_api, wanted) == 0);
}

static int should_inject_locked(const char *api_name, const char *key_str, const char *pattern, sai_status_t *out_status) {
    if (!reload_cfg_locked()) return 0;
    if (!api_selected(api_name)) return 0;
    if (pattern[0] != '\0' && strcmp(pattern, "*") != 0) {
        if (!key_str || strcmp(key_str, pattern) != 0) return 0;
    }
    g_match_count++;
    if (g_match_count <= g_cfg.trigger_after) return 0;
    if (g_cfg.max_faults > 0 && g_fault_count >= g_cfg.max_faults) return 0;
    g_fault_count++;
    *out_status = g_cfg.status_code;
    log_fault_locked(api_name, key_str, g_cfg.status_code);
    return 1;
}

/* ---- Wrapped SAI_API_ROUTE methods ---- */

static sai_status_t wrap_create_route_entry(
    const sai_route_entry_t *route_entry,
    uint32_t attr_count,
    const sai_attribute_t *attr_list)
{
    char pfx[64];
    format_route_prefix(route_entry, pfx, sizeof(pfx));

    sai_status_t inject_st = SAI_STATUS_SUCCESS;
    int inject = 0;
    pthread_mutex_lock(&g_mu);
    inject = should_inject_locked("route", pfx, g_cfg.prefix, &inject_st);
    pthread_mutex_unlock(&g_mu);

    if (inject) {
        return inject_st;
    }
    return g_real_route_api.create_route_entry(route_entry, attr_count, attr_list);
}

static sai_status_t wrap_create_route_entries(
    uint32_t object_count,
    const sai_route_entry_t *route_entry,
    const uint32_t *attr_count,
    const sai_attribute_t **attr_list,
    sai_bulk_op_error_mode_t mode,
    sai_status_t *object_statuses)
{
    int any_fault = 0;
    pthread_mutex_lock(&g_mu);
    int enabled = reload_cfg_locked() && api_selected("route");
    pthread_mutex_unlock(&g_mu);

    if (!enabled || object_count == 0) {
        return g_real_route_api.create_route_entries(
            object_count, route_entry, attr_count, attr_list, mode, object_statuses);
    }

    /* Evaluate each route entry individually so targeted prefix fails authentically
     * while non-matching routes in the same bulk batch are still programmed in libsaivs. */
    for (uint32_t i = 0; i < object_count; i++) {
        char pfx[64];
        format_route_prefix(&route_entry[i], pfx, sizeof(pfx));
        sai_status_t inject_st = SAI_STATUS_SUCCESS;
        int inject = 0;

        pthread_mutex_lock(&g_mu);
        inject = should_inject_locked("route", pfx, g_cfg.prefix, &inject_st);
        pthread_mutex_unlock(&g_mu);

        if (inject) {
            object_statuses[i] = inject_st;
            any_fault = 1;
            if (mode == SAI_BULK_OP_ERROR_MODE_STOP_ON_ERROR) {
                for (uint32_t j = i + 1; j < object_count; j++) {
                    object_statuses[j] = (sai_status_t)-23; /* SAI_STATUS_NOT_EXECUTED */
                }
                return SAI_STATUS_FAILURE;
            }
        } else {
            sai_status_t rc = g_real_route_api.create_route_entry(
                &route_entry[i], attr_count[i], attr_list[i]);
            object_statuses[i] = rc;
            if (rc != SAI_STATUS_SUCCESS) {
                any_fault = 1;
                if (mode == SAI_BULK_OP_ERROR_MODE_STOP_ON_ERROR) {
                    for (uint32_t j = i + 1; j < object_count; j++) {
                        object_statuses[j] = (sai_status_t)-23;
                    }
                    return SAI_STATUS_FAILURE;
                }
            }
        }
    }
    return any_fault ? SAI_STATUS_FAILURE : SAI_STATUS_SUCCESS;
}

/* ---- Wrapped SAI_API_FDB methods ---- */

static sai_status_t wrap_create_fdb_entry(
    const sai_fdb_entry_t *fdb_entry,
    uint32_t attr_count,
    const sai_attribute_t *attr_list)
{
    char mac[32];
    format_fdb_mac(fdb_entry, mac, sizeof(mac));

    sai_status_t inject_st = SAI_STATUS_SUCCESS;
    int inject = 0;
    pthread_mutex_lock(&g_mu);
    inject = should_inject_locked("fdb", mac, g_cfg.mac, &inject_st);
    pthread_mutex_unlock(&g_mu);

    if (inject) {
        return inject_st;
    }
    return g_real_fdb_api.create_fdb_entry(fdb_entry, attr_count, attr_list);
}

static sai_status_t wrap_create_fdb_entries(
    uint32_t object_count,
    const sai_fdb_entry_t *fdb_entry,
    const uint32_t *attr_count,
    const sai_attribute_t **attr_list,
    sai_bulk_op_error_mode_t mode,
    sai_status_t *object_statuses)
{
    int any_fault = 0;
    pthread_mutex_lock(&g_mu);
    int enabled = reload_cfg_locked() && api_selected("fdb");
    pthread_mutex_unlock(&g_mu);

    if (!enabled || object_count == 0) {
        return g_real_fdb_api.create_fdb_entries(
            object_count, fdb_entry, attr_count, attr_list, mode, object_statuses);
    }

    for (uint32_t i = 0; i < object_count; i++) {
        char mac[32];
        format_fdb_mac(&fdb_entry[i], mac, sizeof(mac));
        sai_status_t inject_st = SAI_STATUS_SUCCESS;
        int inject = 0;

        pthread_mutex_lock(&g_mu);
        inject = should_inject_locked("fdb", mac, g_cfg.mac, &inject_st);
        pthread_mutex_unlock(&g_mu);

        if (inject) {
            object_statuses[i] = inject_st;
            any_fault = 1;
            if (mode == SAI_BULK_OP_ERROR_MODE_STOP_ON_ERROR) {
                for (uint32_t j = i + 1; j < object_count; j++) {
                    object_statuses[j] = (sai_status_t)-23;
                }
                return SAI_STATUS_FAILURE;
            }
        } else {
            sai_status_t rc = g_real_fdb_api.create_fdb_entry(
                &fdb_entry[i], attr_count[i], attr_list[i]);
            object_statuses[i] = rc;
            if (rc != SAI_STATUS_SUCCESS) {
                any_fault = 1;
                if (mode == SAI_BULK_OP_ERROR_MODE_STOP_ON_ERROR) {
                    for (uint32_t j = i + 1; j < object_count; j++) {
                        object_statuses[j] = (sai_status_t)-23;
                    }
                    return SAI_STATUS_FAILURE;
                }
            }
        }
    }
    return any_fault ? SAI_STATUS_FAILURE : SAI_STATUS_SUCCESS;
}

/* ---- Wrapped SAI_API_NEXT_HOP_GROUP methods ---- */

static sai_status_t wrap_create_nhg_member(
    sai_object_id_t *next_hop_group_member_id,
    sai_object_id_t switch_id,
    uint32_t attr_count,
    const sai_attribute_t *attr_list)
{
    sai_status_t inject_st = SAI_STATUS_SUCCESS;
    int inject = 0;
    pthread_mutex_lock(&g_mu);
    inject = should_inject_locked("nhg", "nhg_member", "*", &inject_st);
    pthread_mutex_unlock(&g_mu);

    if (inject) {
        return inject_st;
    }
    return g_real_nhg_api.create_next_hop_group_member(
        next_hop_group_member_id, switch_id, attr_count, attr_list);
}

static sai_status_t wrap_create_nhg_members(
    sai_object_id_t switch_id,
    uint32_t object_count,
    const uint32_t *attr_count,
    const sai_attribute_t **attr_list,
    sai_bulk_op_error_mode_t mode,
    sai_object_id_t *object_id,
    sai_status_t *object_statuses)
{
    pthread_mutex_lock(&g_mu);
    int enabled = reload_cfg_locked() && api_selected("nhg");
    pthread_mutex_unlock(&g_mu);

    if (!enabled || object_count == 0) {
        return g_real_nhg_api.create_next_hop_group_members(
            switch_id, object_count, attr_count, attr_list, mode, object_id, object_statuses);
    }

    int any_fault = 0;
    for (uint32_t i = 0; i < object_count; i++) {
        sai_status_t inject_st = SAI_STATUS_SUCCESS;
        int inject = 0;
        pthread_mutex_lock(&g_mu);
        inject = should_inject_locked("nhg", "nhg_member", "*", &inject_st);
        pthread_mutex_unlock(&g_mu);
        if (inject) {
            object_statuses[i] = inject_st;
            any_fault = 1;
            if (mode == SAI_BULK_OP_ERROR_MODE_STOP_ON_ERROR) {
                for (uint32_t j = i + 1; j < object_count; j++) {
                    object_statuses[j] = (sai_status_t)-23;
                }
                return SAI_STATUS_FAILURE;
            }
        } else {
            sai_status_t rc = g_real_nhg_api.create_next_hop_group_member(
                &object_id[i], switch_id, attr_count[i], attr_list[i]);
            object_statuses[i] = rc;
            if (rc != SAI_STATUS_SUCCESS) {
                any_fault = 1;
                if (mode == SAI_BULK_OP_ERROR_MODE_STOP_ON_ERROR) {
                    for (uint32_t j = i + 1; j < object_count; j++) {
                        object_statuses[j] = (sai_status_t)-23;
                    }
                    return SAI_STATUS_FAILURE;
                }
            }
        }
    }
    return any_fault ? SAI_STATUS_FAILURE : SAI_STATUS_SUCCESS;
}

/* ---- Exported LD_PRELOAD hook: sai_api_query ---- */

sai_status_t sai_api_query(int32_t api, void **api_method_table) {
    pthread_mutex_lock(&g_mu);
    if (!g_real_sai_api_query) {
        g_real_sai_api_query = (sai_api_query_fn)dlsym(RTLD_NEXT, "sai_api_query");
        if (!g_real_sai_api_query) {
            void *h = dlopen("libsaivs.so.0", RTLD_LAZY | RTLD_LOCAL);
            if (h) {
                g_real_sai_api_query = (sai_api_query_fn)dlsym(h, "sai_api_query");
            }
        }
    }
    sai_api_query_fn real_fn = g_real_sai_api_query;
    pthread_mutex_unlock(&g_mu);

    if (!real_fn) {
        return SAI_STATUS_FAILURE;
    }

    void *real_tbl = NULL;
    sai_status_t rc = real_fn(api, &real_tbl);
    if (rc != SAI_STATUS_SUCCESS || !real_tbl || !api_method_table) {
        if (api_method_table) *api_method_table = real_tbl;
        return rc;
    }

    pthread_mutex_lock(&g_mu);
    if (api == SAI_API_ROUTE) {
        memcpy(&g_real_route_api, real_tbl, sizeof(sai_route_api_t));
        memcpy(&g_wrap_route_api, real_tbl, sizeof(sai_route_api_t));
        if (g_real_route_api.create_route_entry) {
            g_wrap_route_api.create_route_entry = wrap_create_route_entry;
        }
        if (g_real_route_api.create_route_entries) {
            g_wrap_route_api.create_route_entries = wrap_create_route_entries;
        }
        g_route_wrapped = 1;
        *api_method_table = &g_wrap_route_api;
    } else if (api == SAI_API_FDB) {
        memcpy(&g_real_fdb_api, real_tbl, sizeof(sai_fdb_api_t));
        memcpy(&g_wrap_fdb_api, real_tbl, sizeof(sai_fdb_api_t));
        if (g_real_fdb_api.create_fdb_entry) {
            g_wrap_fdb_api.create_fdb_entry = wrap_create_fdb_entry;
        }
        if (g_real_fdb_api.create_fdb_entries) {
            g_wrap_fdb_api.create_fdb_entries = wrap_create_fdb_entries;
        }
        g_fdb_wrapped = 1;
        *api_method_table = &g_wrap_fdb_api;
    } else if (api == SAI_API_NEXT_HOP_GROUP) {
        memcpy(&g_real_nhg_api, real_tbl, sizeof(sai_next_hop_group_api_t));
        memcpy(&g_wrap_nhg_api, real_tbl, sizeof(sai_next_hop_group_api_t));
        if (g_real_nhg_api.create_next_hop_group_member) {
            g_wrap_nhg_api.create_next_hop_group_member = wrap_create_nhg_member;
        }
        if (g_real_nhg_api.create_next_hop_group_members) {
            g_wrap_nhg_api.create_next_hop_group_members = wrap_create_nhg_members;
        }
        g_nhg_wrapped = 1;
        *api_method_table = &g_wrap_nhg_api;
    } else {
        *api_method_table = real_tbl;
    }
    pthread_mutex_unlock(&g_mu);
    return SAI_STATUS_SUCCESS;
}
