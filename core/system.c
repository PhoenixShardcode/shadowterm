/* ShadowTerm C core - Linux system helpers. */
#define _POSIX_C_SOURCE 200809L
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/statvfs.h>

#include "core.h"

const char *st_core_version(void)
{
    return ST_CORE_VERSION;
}

int st_uptime_seconds(double *out)
{
    if (out == NULL)
        return -EINVAL;

    FILE *f = fopen("/proc/uptime", "r");
    if (f == NULL)
        return -errno;

    double up = 0.0;
    int n = fscanf(f, "%lf", &up);
    fclose(f);

    if (n != 1 || up < 0.0)
        return -EIO;

    *out = up;
    return 0;
}

int st_cpu_times(st_cpu_times_t *out)
{
    if (out == NULL)
        return -EINVAL;

    FILE *f = fopen("/proc/stat", "r");
    if (f == NULL)
        return -errno;

    char line[512];
    if (fgets(line, sizeof(line), f) == NULL) {
        int err = ferror(f) ? errno : EIO;
        fclose(f);
        return -err;
    }
    fclose(f);

    if (strncmp(line, "cpu ", 4) != 0)
        return -EIO;

    st_cpu_times_t tmp = {0};
    int parsed = sscanf(
        line + 4,
        "%llu %llu %llu %llu %llu %llu %llu %llu",
        (unsigned long long *)&tmp.user,
        (unsigned long long *)&tmp.nice,
        (unsigned long long *)&tmp.system,
        (unsigned long long *)&tmp.idle,
        (unsigned long long *)&tmp.iowait,
        (unsigned long long *)&tmp.irq,
        (unsigned long long *)&tmp.softirq,
        (unsigned long long *)&tmp.steal
    );
    if (parsed < 4)
        return -EIO;

    *out = tmp;
    return 0;
}

int st_mem_info(st_mem_info_t *out)
{
    if (out == NULL)
        return -EINVAL;

    FILE *f = fopen("/proc/meminfo", "r");
    if (f == NULL)
        return -errno;

    char line[256];
    int got_total = 0;
    int got_avail = 0;
    uint64_t total_kb = 0;
    uint64_t avail_kb = 0;
    uint64_t free_kb = 0;
    uint64_t buffers_kb = 0;
    uint64_t cached_kb = 0;

    while (fgets(line, sizeof(line), f) != NULL) {
        unsigned long long val = 0;
        if (sscanf(line, "MemTotal: %llu kB", &val) == 1) {
            total_kb = (uint64_t)val;
            got_total = 1;
        } else if (sscanf(line, "MemAvailable: %llu kB", &val) == 1) {
            avail_kb = (uint64_t)val;
            got_avail = 1;
        } else if (sscanf(line, "MemFree: %llu kB", &val) == 1) {
            free_kb = (uint64_t)val;
        } else if (sscanf(line, "Buffers: %llu kB", &val) == 1) {
            buffers_kb = (uint64_t)val;
        } else if (sscanf(line, "Cached: %llu kB", &val) == 1) {
            cached_kb = (uint64_t)val;
        }
        if (got_total && got_avail)
            break;
    }
    fclose(f);

    if (!got_total)
        return -EIO;

    if (!got_avail)
        avail_kb = free_kb + buffers_kb + cached_kb;

    out->total_kb = total_kb;
    out->available_kb = avail_kb;
    return 0;
}

int st_disk_info(const char *path, st_disk_info_t *out)
{
    if (path == NULL || out == NULL)
        return -EINVAL;

    struct statvfs st;
    if (statvfs(path, &st) != 0)
        return -errno;

    uint64_t block_size = (uint64_t)(st.f_frsize ? st.f_frsize : st.f_bsize);
    out->total_bytes = (uint64_t)st.f_blocks * block_size;
    out->free_bytes = (uint64_t)st.f_bfree * block_size;
    out->available_bytes = (uint64_t)st.f_bavail * block_size;
    return 0;
}

static int read_thermal_file(const char *path, double *out_celsius)
{
    FILE *f = fopen(path, "r");
    if (f == NULL)
        return -errno;

    long raw = 0;
    int n = fscanf(f, "%ld", &raw);
    fclose(f);

    if (n != 1)
        return -EIO;

    /* Linux thermal sysfs exposes millidegrees Celsius (e.g., 48500 -> 48.5 C). */
    double celsius = (raw > 1000 || raw < -1000) ? ((double)raw / 1000.0) : (double)raw;
    if (celsius < -50.0 || celsius > 150.0)
        return -ERANGE;

    *out_celsius = celsius;
    return 0;
}

int st_cpu_temp_celsius(double *out)
{
    if (out == NULL)
        return -EINVAL;

    /* Prefer thermal_zone0 (standard SoC thermal zone on Raspberry Pi 4 & many x86 boards). */
    if (read_thermal_file("/sys/class/thermal/thermal_zone0/temp", out) == 0)
        return 0;

    DIR *dir = opendir("/sys/class/thermal");
    if (dir == NULL)
        return -errno;

    struct dirent *ent;
    int last_err = -ENOENT;
    while ((ent = readdir(dir)) != NULL) {
        if (strncmp(ent->d_name, "thermal_zone", 12) != 0)
            continue;
        char path[320];
        int written = snprintf(
            path, sizeof(path), "/sys/class/thermal/%s/temp", ent->d_name
        );
        if (written < 0 || (size_t)written >= sizeof(path))
            continue;
        int rc = read_thermal_file(path, out);
        if (rc == 0) {
            closedir(dir);
            return 0;
        }
        last_err = rc;
    }

    closedir(dir);
    return last_err;
}
