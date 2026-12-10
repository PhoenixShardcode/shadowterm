/* ShadowTerm C core - Linux network interface and socket helpers. */
#define _DEFAULT_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include "core.h"

static void trim_whitespace(char *str)
{
    size_t len = strlen(str);
    while (len > 0 && (str[len - 1] == '\n' || str[len - 1] == '\r' ||
                       str[len - 1] == ' '  || str[len - 1] == '\t')) {
        str[--len] = '\0';
    }
}

static void read_sysfs_string(
    const char *iface, const char *attr, char *buf, size_t buf_len, const char *fallback
)
{
    snprintf(buf, buf_len, "%.*s", (int)(buf_len - 1), fallback);
    char path[256];
    int n = snprintf(path, sizeof(path), "/sys/class/net/%s/%s", iface, attr);
    if (n < 0 || (size_t)n >= sizeof(path))
        return;

    FILE *f = fopen(path, "r");
    if (f == NULL)
        return;

    if (fgets(buf, (int)buf_len, f) != NULL) {
        trim_whitespace(buf);
        if (buf[0] == '\0')
            snprintf(buf, buf_len, "%.*s", (int)(buf_len - 1), fallback);
    }
    fclose(f);
}

static uint32_t read_sysfs_u32(const char *iface, const char *attr, uint32_t fallback)
{
    char path[256];
    int n = snprintf(path, sizeof(path), "/sys/class/net/%s/%s", iface, attr);
    if (n < 0 || (size_t)n >= sizeof(path))
        return fallback;

    FILE *f = fopen(path, "r");
    if (f == NULL)
        return fallback;

    unsigned long val = 0;
    int scanned = fscanf(f, "%lu", &val);
    fclose(f);
    if (scanned != 1)
        return fallback;
    return (uint32_t)val;
}

static void populate_ipv4_addresses(st_net_iface_t *ifaces, size_t count)
{
    if (count == 0)
        return;

    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0 || ifap == NULL)
        return;

    for (struct ifaddrs *ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
        if (ifa->ifa_name == NULL || ifa->ifa_addr == NULL)
            continue;
        if (ifa->ifa_addr->sa_family != AF_INET)
            continue;

        for (size_t i = 0; i < count; i++) {
            if (strcmp(ifaces[i].name, ifa->ifa_name) == 0) {
                if (ifa->ifa_flags & IFF_LOOPBACK)
                    ifaces[i].is_loopback = 1;
                if (ifaces[i].ipv4[0] == '\0') {
                    const struct sockaddr_in *sin = (const struct sockaddr_in *)ifa->ifa_addr;
                    char addr_buf[INET_ADDRSTRLEN] = {0};
                    if (inet_ntop(AF_INET, &sin->sin_addr, addr_buf, sizeof(addr_buf)) != NULL) {
                        snprintf(
                            ifaces[i].ipv4,
                            sizeof(ifaces[i].ipv4),
                            "%.*s",
                            (int)(sizeof(ifaces[i].ipv4) - 1),
                            addr_buf
                        );
                    }
                }
                break;
            }
        }
    }

    freeifaddrs(ifap);
}

int st_net_interfaces(st_net_iface_t *out, size_t max_ifaces, size_t *out_count)
{
    if (out == NULL || out_count == NULL || max_ifaces == 0)
        return -EINVAL;

    FILE *f = fopen("/proc/net/dev", "r");
    if (f == NULL)
        return -errno;

    char line[512];
    size_t count = 0;
    int line_no = 0;

    while (fgets(line, sizeof(line), f) != NULL) {
        line_no++;
        /* Skip the two header lines in /proc/net/dev */
        if (line_no <= 2)
            continue;

        char *colon = strchr(line, ':');
        if (colon == NULL)
            continue;

        *colon = '\0';
        char *name = line;
        while (*name == ' ' || *name == '\t')
            name++;
        trim_whitespace(name);

        if (name[0] == '\0')
            continue;

        if (count >= max_ifaces)
            break;

        unsigned long long rx_bytes = 0, rx_packets = 0, rx_errs = 0, rx_drop = 0;
        unsigned long long rx_fifo = 0, rx_frame = 0, rx_compressed = 0, rx_multicast = 0;
        unsigned long long tx_bytes = 0, tx_packets = 0, tx_errs = 0, tx_drop = 0;
        unsigned long long tx_fifo = 0, tx_colls = 0, tx_carrier = 0, tx_compressed = 0;

        int parsed = sscanf(
            colon + 1,
            "%llu %llu %llu %llu %llu %llu %llu %llu "
            "%llu %llu %llu %llu %llu %llu %llu %llu",
            &rx_bytes, &rx_packets, &rx_errs, &rx_drop,
            &rx_fifo, &rx_frame, &rx_compressed, &rx_multicast,
            &tx_bytes, &tx_packets, &tx_errs, &tx_drop,
            &tx_fifo, &tx_colls, &tx_carrier, &tx_compressed
        );
        if (parsed < 11)
            continue;

        st_net_iface_t *item = &out[count];
        memset(item, 0, sizeof(*item));
        snprintf(item->name, sizeof(item->name), "%.*s", (int)(sizeof(item->name) - 1), name);
        read_sysfs_string(name, "operstate", item->operstate, sizeof(item->operstate), "unknown");
        item->mtu = read_sysfs_u32(name, "mtu", 0);
        if (strcmp(name, "lo") == 0)
            item->is_loopback = 1;

        item->rx_bytes = (uint64_t)rx_bytes;
        item->rx_packets = (uint64_t)rx_packets;
        item->rx_errs = (uint64_t)rx_errs;
        item->tx_bytes = (uint64_t)tx_bytes;
        item->tx_packets = (uint64_t)tx_packets;
        item->tx_errs = (uint64_t)tx_errs;
        count++;
    }
    fclose(f);

    populate_ipv4_addresses(out, count);
    *out_count = count;
    return 0;
}

static int parse_proc_net_sockets(const char *path, int is_tcp, st_net_conn_summary_t *summary)
{
    FILE *f = fopen(path, "r");
    if (f == NULL)
        return -errno;

    char line[512];
    int line_no = 0;
    while (fgets(line, sizeof(line), f) != NULL) {
        line_no++;
        if (line_no == 1)
            continue;

        unsigned int sl = 0;
        char local_addr[128] = {0};
        char rem_addr[128] = {0};
        unsigned int st = 0;

        int parsed = sscanf(line, " %u: %127s %127s %x", &sl, local_addr, rem_addr, &st);
        if (parsed < 4)
            continue;

        if (!is_tcp) {
            summary->udp_total++;
            continue;
        }

        /* Linux kernel TCP states (include/net/tcp_states.h):
         * 0x01 = TCP_ESTABLISHED, 0x0A = TCP_LISTEN, 0x06 = TCP_TIME_WAIT */
        if (st == 0x01) {
            summary->tcp_established++;
        } else if (st == 0x0A) {
            summary->tcp_listen++;
        } else if (st == 0x06) {
            summary->tcp_time_wait++;
        } else {
            summary->tcp_other++;
        }
    }
    fclose(f);
    return 0;
}

int st_net_conn_summary(st_net_conn_summary_t *out)
{
    if (out == NULL)
        return -EINVAL;

    memset(out, 0, sizeof(*out));
    int rc_tcp4 = parse_proc_net_sockets("/proc/net/tcp", 1, out);
    int rc_tcp6 = parse_proc_net_sockets("/proc/net/tcp6", 1, out);
    int rc_udp4 = parse_proc_net_sockets("/proc/net/udp", 0, out);
    int rc_udp6 = parse_proc_net_sockets("/proc/net/udp6", 0, out);

    if (rc_tcp4 != 0 && rc_tcp6 != 0 && rc_udp4 != 0 && rc_udp6 != 0)
        return rc_tcp4;
    return 0;
}
