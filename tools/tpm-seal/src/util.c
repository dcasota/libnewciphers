/* tpm-seal: messages, files, authorization values, process hardening. */
#if !defined(_WIN32) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "tpm_seal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#ifdef _WIN32
#include <io.h>
#define ts_open _open
#define ts_close _close
#define ts_writefd _write
#define ts_unlink _unlink
#else
#include <unistd.h>
#include <sys/resource.h>
#if defined(__linux__)
#include <sys/prctl.h>
#endif
#define ts_open open
#define ts_close close
#define ts_writefd write
#define ts_unlink unlink
#endif

#include "nc_common.h"

void ts_err(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fputs("tpm-seal: error: ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

void ts_info(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fputs("tpm-seal: ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

int ts_read_file(const char *path, size_t max, uint8_t **buf, size_t *len)
{
    FILE *f;
    uint8_t *b;
    size_t n = 0, cap = 4096;
    int is_stdin = strcmp(path, "-") == 0;

    *buf = NULL;
    *len = 0;
    f = is_stdin ? stdin : fopen(path, "rb");
    if (f == NULL) {
        ts_err("cannot open %s: %s", path, strerror(errno));
        return -1;
    }
#ifdef _WIN32
    if (is_stdin)
        _setmode(_fileno(stdin), _O_BINARY);
#endif
    b = malloc(cap);
    if (b == NULL) {
        if (!is_stdin)
            fclose(f);
        ts_err("out of memory");
        return -1;
    }
    for (;;) {
        size_t got;
        if (n == cap) {
            /* Grow by copying, so that no secret is left behind in freed memory by realloc. */
            size_t ncap = cap * 2;
            uint8_t *nb;
            if (cap > max) {
                break;
            }
            nb = malloc(ncap);
            if (nb == NULL) {
                nc_memzero(b, n);
                free(b);
                if (!is_stdin)
                    fclose(f);
                ts_err("out of memory");
                return -1;
            }
            memcpy(nb, b, n);
            nc_memzero(b, n);
            free(b);
            b = nb;
            cap = ncap;
        }
        got = fread(b + n, 1, cap - n, f);
        n += got;
        if (got == 0)
            break;
    }
    if (ferror(f) || n > max) {
        int toolarge = n > max;
        nc_memzero(b, cap);
        free(b);
        if (!is_stdin)
            fclose(f);
        if (toolarge)
            ts_err("%s: larger than %lu octets", path, (unsigned long)max);
        else
            ts_err("cannot read %s", path);
        return -1;
    }
    if (!is_stdin)
        fclose(f);
    *buf = b;
    *len = n;
    return 0;
}

int ts_write_new_file(const char *path, const uint8_t *data, size_t len)
{
    int fd;
    size_t off = 0;
#ifdef _WIN32
    /* The mode sets only the read-only flag on Windows; the file gets the access control list
     * its directory hands down. */
    fd = ts_open(path, _O_WRONLY | _O_CREAT | _O_EXCL | _O_BINARY, _S_IREAD | _S_IWRITE);
#else
    fd = ts_open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
#endif
    if (fd < 0) {
        if (errno == EEXIST)
            ts_err("%s exists; it is not overwritten", path);
        else
            ts_err("cannot create %s: %s", path, strerror(errno));
        return -1;
    }
#ifndef _WIN32
    /* The umask can only remove bits; make sure of 0600 on the descriptor itself. */
    if (fchmod(fd, 0600) != 0) {
        ts_err("cannot set the mode of %s: %s", path, strerror(errno));
        ts_close(fd);
        ts_unlink(path);
        return -1;
    }
#endif
    while (off < len) {
        size_t chunk = len - off > 65536 ? 65536 : len - off;
#ifdef _WIN32
        int w = ts_writefd(fd, data + off, (unsigned)chunk);
#else
        ssize_t w = ts_writefd(fd, data + off, chunk);
#endif
        if (w <= 0) {
            if (w < 0 && errno == EINTR)
                continue;
            ts_err("cannot write %s: %s", path, strerror(errno));
            ts_close(fd);
            ts_unlink(path);
            return -1;
        }
        off += (size_t)w;
    }
#ifndef _WIN32
    if (fsync(fd) != 0) {
        ts_err("cannot write %s: %s", path, strerror(errno));
        ts_close(fd);
        ts_unlink(path);
        return -1;
    }
#endif
    if (ts_close(fd) != 0) {
        ts_err("cannot write %s: %s", path, strerror(errno));
        ts_unlink(path);
        return -1;
    }
    return 0;
}

int ts_read_auth(const char *path, TPM2B_AUTH *auth, size_t maxlen)
{
    uint8_t *b = NULL;
    size_t n = 0, cap = sizeof(auth->buffer);

    memset(auth, 0, sizeof(*auth));
    if (maxlen < cap)
        cap = maxlen;
    /* Read at most cap + 2 octets of content (the value and a line end). */
    if (ts_read_file(path, cap + 2, &b, &n) != 0)
        return -1;
    if (n > 0 && b[n - 1] == '\n') {
        n--;
        if (n > 0 && b[n - 1] == '\r')
            n--;
    }
    if (n == 0 || n > cap) {
        nc_memzero(b, n + 2 > cap + 2 ? n + 2 : cap + 2);
        free(b);
        if (n == 0)
            ts_err("%s: the authorization value is empty (leave the option out for none)", path);
        else
            ts_err("%s: the authorization value is longer than %lu octets (the digest size of "
                   "the name algorithm SHA-256; TPM 2.0 Library Part 1, authValue)",
                   path, (unsigned long)cap);
        return -1;
    }
    memcpy(auth->buffer, b, n);
    auth->size = (UINT16)n;
    nc_memzero(b, n);
    free(b);
    return 0;
}

int ts_harden_process(void)
{
#ifndef _WIN32
    struct rlimit rl;
    rl.rlim_cur = 0;
    rl.rlim_max = 0;
    if (setrlimit(RLIMIT_CORE, &rl) != 0) {
        ts_err("cannot disable core dumps: %s", strerror(errno));
        return -1;
    }
#if defined(__linux__)
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) {
        ts_err("cannot mark the process non-dumpable: %s", strerror(errno));
        return -1;
    }
#endif
#endif
    return 0;
}
