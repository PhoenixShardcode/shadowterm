/* ShadowTerm C core - read-only forensic file metadata & Linux AF_ALG SHA-256 hashing. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <linux/if_alg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "core.h"

#ifndef AF_ALG
#define AF_ALG 38
#endif

int st_file_meta(const char *path, st_file_meta_t *out)
{
    if (path == NULL || out == NULL)
        return -EINVAL;

    struct stat st;
    if (lstat(path, &st) != 0)
        return -errno;

    memset(out, 0, sizeof(*out));
    out->size_bytes = (uint64_t)st.st_size;
    out->inode = (uint64_t)st.st_ino;
    out->mode = (uint32_t)st.st_mode;
    out->uid = (uint32_t)st.st_uid;
    out->gid = (uint32_t)st.st_gid;
    out->mtime_sec = (int64_t)st.st_mtime;
    out->is_regular = S_ISREG(st.st_mode) ? 1 : 0;
    out->is_symlink = S_ISLNK(st.st_mode) ? 1 : 0;
    return 0;
}

int st_sha256_file(const char *path, char hex_out[65], uint64_t *bytes_read)
{
    if (path == NULL || hex_out == NULL)
        return -EINVAL;

    int file_fd = open(path, O_RDONLY | O_CLOEXEC);
    if (file_fd < 0)
        return -errno;

    struct stat st;
    if (fstat(file_fd, &st) != 0) {
        int err = errno;
        close(file_fd);
        return -err;
    }
    if (!S_ISREG(st.st_mode)) {
        close(file_fd);
        return -EISDIR;
    }

    int alg_fd = socket(AF_ALG, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (alg_fd < 0) {
        int err = errno;
        close(file_fd);
        return -err;
    }

    struct sockaddr_alg sa;
    memset(&sa, 0, sizeof(sa));
    sa.salg_family = AF_ALG;
    memcpy(sa.salg_type, "hash", 4);
    memcpy(sa.salg_name, "sha256", 6);

    if (bind(alg_fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        int err = errno;
        close(alg_fd);
        close(file_fd);
        return -err;
    }

    int op_fd = accept(alg_fd, NULL, NULL);
    close(alg_fd);
    if (op_fd < 0) {
        int err = errno;
        close(file_fd);
        return -err;
    }

    uint8_t buf[65536];
    uint64_t total = 0;
    for (;;) {
        ssize_t r = read(file_fd, buf, sizeof(buf));
        if (r < 0) {
            if (errno == EINTR)
                continue;
            int err = errno;
            close(op_fd);
            close(file_fd);
            return -err;
        }
        if (r == 0)
            break;

        size_t off = 0;
        while (off < (size_t)r) {
            ssize_t w = send(op_fd, buf + off, (size_t)r - off, MSG_MORE);
            if (w < 0) {
                if (errno == EINTR)
                    continue;
                int err = errno;
                close(op_fd);
                close(file_fd);
                return -err;
            }
            off += (size_t)w;
        }
        total += (uint64_t)r;
    }
    close(file_fd);

    uint8_t digest[32];
    ssize_t dlen = read(op_fd, digest, sizeof(digest));
    int read_err = errno;
    close(op_fd);

    if (dlen != (ssize_t)sizeof(digest))
        return -(read_err ? read_err : EIO);

    static const char hex_digits[] = "0123456789abcdef";
    for (size_t i = 0; i < sizeof(digest); i++) {
        hex_out[i * 2] = hex_digits[(digest[i] >> 4) & 0x0f];
        hex_out[i * 2 + 1] = hex_digits[digest[i] & 0x0f];
    }
    hex_out[64] = '\0';

    if (bytes_read != NULL)
        *bytes_read = total;
    return 0;
}
