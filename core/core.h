/* ShadowTerm C core - public interface (keep small and stable; Python binds to this via ctypes). */
#ifndef SHADOWTERM_CORE_H
#define SHADOWTERM_CORE_H

#include <stddef.h>
#include <stdint.h>

#define ST_CORE_VERSION   "0.4.0"
#define ST_IFACE_NAME_MAX 32
#define ST_ADDR_STR_MAX   64
#define ST_STATE_STR_MAX  16
#define ST_MAX_INTERFACES 32

typedef struct {
    uint64_t user;
    uint64_t nice;
    uint64_t system;
    uint64_t idle;
    uint64_t iowait;
    uint64_t irq;
    uint64_t softirq;
    uint64_t steal;
} st_cpu_times_t;

typedef struct {
    uint64_t total_kb;
    uint64_t available_kb;
} st_mem_info_t;

typedef struct {
    uint64_t total_bytes;
    uint64_t free_bytes;
    uint64_t available_bytes;
} st_disk_info_t;

typedef struct {
    char name[ST_IFACE_NAME_MAX];
    char operstate[ST_STATE_STR_MAX];
    char ipv4[ST_ADDR_STR_MAX];
    uint32_t mtu;
    uint8_t is_loopback;
    uint64_t rx_bytes;
    uint64_t rx_packets;
    uint64_t rx_errs;
    uint64_t tx_bytes;
    uint64_t tx_packets;
    uint64_t tx_errs;
} st_net_iface_t;

typedef struct {
    uint32_t tcp_established;
    uint32_t tcp_listen;
    uint32_t tcp_time_wait;
    uint32_t tcp_other;
    uint32_t udp_total;
} st_net_conn_summary_t;

typedef struct {
    uint64_t size_bytes;
    uint64_t inode;
    uint32_t mode;
    uint32_t uid;
    uint32_t gid;
    int64_t mtime_sec;
    uint8_t is_regular;
    uint8_t is_symlink;
} st_file_meta_t;

/* Version string of the compiled core. Never returns NULL. */
const char *st_core_version(void);

/* System monitoring helpers (core/system.c) */
int st_uptime_seconds(double *out);
int st_cpu_times(st_cpu_times_t *out);
int st_mem_info(st_mem_info_t *out);
int st_disk_info(const char *path, st_disk_info_t *out);
int st_cpu_temp_celsius(double *out);

/* Network monitoring helpers (core/network.c) */
int st_net_interfaces(st_net_iface_t *out, size_t max_ifaces, size_t *out_count);
int st_net_conn_summary(st_net_conn_summary_t *out);

/* File integrity helpers (core/integrity.c) */
int st_file_meta(const char *path, st_file_meta_t *out);
int st_sha256_file(const char *path, char hex_out[65], uint64_t *bytes_read);

#endif
