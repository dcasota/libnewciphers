/* libnewciphers - reader of the record files of the external conformance suites that
 * tools/wycheproof/convert_hpke_ascon.py and tools/acvp/convert_xwing_ascon.py write
 * (format: the text at the top of those scripts). Test helper code, not test data.
 *
 *   # comment                  ignored
 *   key = value                a field of the file, of the current group or of the current test
 *   group = <n>                starts a group (its fields follow, up to the first tcId)
 *   tcId = <n>                 starts a test
 *   end                        ends a test: nc_rec_next() returns it
 *
 * Usage:
 *   nc_rec r;
 *   if (nc_rec_open(&r, "file.txt") == 0) {
 *       while (nc_rec_next(&r) == 1) { ... nc_rec_get(&r.test, "key") ... }
 *       ok = !r.error;
 *       nc_rec_close(&r);
 *   }
 * Every malformed line sets r.error and stops the file (nc_rec_next returns -1): a file that
 * cannot be read completely fails the test instead of being run in part. */
#ifndef NC_TEST_RECORDS_H
#define NC_TEST_RECORDS_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NC_REC_LINE (64 * 1024) /* the converters stop at lines of more than 40000 bytes */

typedef struct {
    char *k, *v;
} nc_kv;

typedef struct {
    nc_kv *a;
    size_t n, cap;
} nc_kvs;

typedef struct {
    FILE *fp;
    const char *name;
    unsigned long lineno;
    char *buf;
    nc_kvs file, group, test;
    long groups;   /* number of "group =" lines read */
    long tests;    /* number of tests returned */
    int error;
} nc_rec;

static inline void nc_kvs_clear(nc_kvs *s)
{
    size_t i;
    for (i = 0; i < s->n; i++) free(s->a[i].k);
    s->n = 0;
}

static inline void nc_kvs_free(nc_kvs *s)
{
    nc_kvs_clear(s);
    free(s->a);
    s->a = NULL;
    s->cap = 0;
}

/* one allocation per entry: "key\0value\0" */
static inline int nc_kvs_add(nc_kvs *s, const char *k, size_t kn, const char *v, size_t vn)
{
    char *p;
    if (s->n == s->cap) {
        size_t cap = s->cap ? 2 * s->cap : 32;
        nc_kv *a = (nc_kv *)realloc(s->a, cap * sizeof *a);
        if (!a) return -1;
        s->a = a;
        s->cap = cap;
    }
    p = (char *)malloc(kn + vn + 2);
    if (!p) return -1;
    memcpy(p, k, kn);
    p[kn] = 0;
    memcpy(p + kn + 1, v, vn);
    p[kn + 1 + vn] = 0;
    s->a[s->n].k = p;
    s->a[s->n].v = p + kn + 1;
    s->n++;
    return 0;
}

/* the value of the first entry named k, or NULL */
static inline const char *nc_rec_get(const nc_kvs *s, const char *k)
{
    size_t i;
    for (i = 0; i < s->n; i++)
        if (strcmp(s->a[i].k, k) == 0) return s->a[i].v;
    return NULL;
}

static inline void nc_rec_fail(nc_rec *r, const char *what)
{
    if (!r->error) printf("FAIL %s line %lu: %s\n", r->name, r->lineno, what);
    r->error = 1;
}

static inline int nc_rec_open(nc_rec *r, const char *name)
{
    memset(r, 0, sizeof *r);
    r->name = name;
    r->fp = fopen(name, "rb");
    r->buf = (char *)malloc(NC_REC_LINE);
    if (!r->fp || !r->buf) {
        printf("FAIL cannot open %s\n", name);
        if (r->fp) fclose(r->fp);
        free(r->buf);
        r->fp = NULL;
        r->buf = NULL;
        r->error = 1;
        return -1;
    }
    return 0;
}

static inline void nc_rec_close(nc_rec *r)
{
    if (r->fp) fclose(r->fp);
    free(r->buf);
    nc_kvs_free(&r->file);
    nc_kvs_free(&r->group);
    nc_kvs_free(&r->test);
    r->fp = NULL;
    r->buf = NULL;
}

/* 1: a complete test is in r->test (group fields in r->group, file fields in r->file);
 * 0: end of file after a complete last test; -1: malformed file (r->error is set). */
static inline int nc_rec_next(nc_rec *r)
{
    int in_test = 0;
    if (r->error) return -1;
    nc_kvs_clear(&r->test);
    while (fgets(r->buf, NC_REC_LINE, r->fp)) {
        char *s = r->buf, *eqp;
        size_t n = strlen(s);
        r->lineno++;
        if (n == 0 || s[n - 1] != '\n') {
            nc_rec_fail(r, "line too long or without a line end");
            return -1;
        }
        s[--n] = 0;
        if (n == 0 || s[0] == '#') continue;
        if (strcmp(s, "end") == 0) {
            if (!in_test) {
                nc_rec_fail(r, "'end' outside a test");
                return -1;
            }
            r->tests++;
            return 1;
        }
        eqp = strstr(s, " =");
        if (!eqp || (eqp[2] != 0 && eqp[2] != ' ')) {
            nc_rec_fail(r, "not a 'key = value' line");
            return -1;
        }
        {
            const char *v = eqp[2] ? eqp + 3 : eqp + 2;
            size_t kn = (size_t)(eqp - s), vn = strlen(v);
            nc_kvs *dst;
            if (kn == 4 && strncmp(s, "tcId", 4) == 0) {
                if (in_test || r->groups == 0) {
                    nc_rec_fail(r, "unexpected tcId");
                    return -1;
                }
                in_test = 1;
            }
            if (kn == 5 && strncmp(s, "group", 5) == 0) {
                if (in_test) {
                    nc_rec_fail(r, "group inside a test");
                    return -1;
                }
                nc_kvs_clear(&r->group);
                r->groups++;
            }
            dst = in_test ? &r->test : (r->groups ? &r->group : &r->file);
            if (nc_kvs_add(dst, s, kn, v, vn) != 0) {
                nc_rec_fail(r, "out of memory");
                return -1;
            }
        }
    }
    if (ferror(r->fp)) nc_rec_fail(r, "read error");
    else if (in_test) nc_rec_fail(r, "last test has no 'end'");
    return r->error ? -1 : 0;
}

static inline int nc_rec_hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Decodes hex text into a new buffer (at least 1 byte, so never NULL for valid input); *n is
 * the number of bytes. NULL for v == NULL, odd length or a character that is not hex. */
static inline uint8_t *nc_rec_hex(const char *v, size_t *n)
{
    size_t len, i;
    uint8_t *b;
    *n = 0;
    if (!v) return NULL;
    len = strlen(v);
    if (len % 2) return NULL;
    b = (uint8_t *)malloc(len / 2 + 1);
    if (!b) return NULL;
    for (i = 0; i < len / 2; i++) {
        int hi = nc_rec_hexval((unsigned char)v[2 * i]), lo = nc_rec_hexval((unsigned char)v[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            free(b);
            return NULL;
        }
        b[i] = (uint8_t)(hi << 4 | lo);
    }
    *n = len / 2;
    return b;
}

/* a decimal field; -1 if absent or not a number */
static inline long nc_rec_num(const nc_kvs *s, const char *k)
{
    const char *v = nc_rec_get(s, k);
    char *e;
    long x;
    if (!v || !*v) return -1;
    x = strtol(v, &e, 10);
    return *e ? -1 : x;
}

#endif
