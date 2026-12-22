/* Misuse harness, C side (template of the skill api-misuse-and-parity).
 *
 * misuse_harness.py emit copies this file and writes dispatch.inc next to it: one call_<name>()
 * per C function of the case table, generated from the parameter roles in _spec.py. This file
 * reads the case table (cases.txt, format in misuse_cases.py), runs every case and prints one
 * result line per case:
 *
 *   case=<id> steps=<v0>,<v1>,... out.<name>=<hex> state.<name>=<zero|untouched|dirty|overflow>
 *
 * A verdict is ok, err:<return code>, value:<n> (lookups, flags) or na:<reason>. Every output
 * buffer is filled with the sentinel 0xA5 before the call and followed by GUARD sentinel bytes;
 * after a failed call its state says whether it was zeroed, left alone or partly written, and a
 * changed guard byte is an out-of-bounds write (overflow) in any case.
 *
 * Usage: misuse_c <cases.txt> [first case id]. "begin <id>" is printed (and flushed) before
 * each case, so that the runner can restart after a crash and blame the right case. */
#define __USE_MINGW_ANSI_STDIO 1     /* %llu and %lld with the MinGW C library */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define GUARD 64
#define SENTINEL 0xA5
#define MAXKV 256
#define MAXSTEPS 8
#define MAXOUT 16

struct kv { char *key; char *val; };
struct kase { int id; char *alias; int nkv; struct kv kv[MAXKV]; int steps; };
struct buf { uint8_t *p; size_t n; int null; };
struct outb { const char *name; uint8_t *p; size_t cap; size_t alloc; size_t *lenp; size_t len; };
struct res {
    char verdict[48];
    int nout;
    struct outb out[MAXOUT];
    int na;
    char na_why[64];
};
struct handle { int step; const char *name; void *p; };

static struct handle handles[MAXSTEPS * 4];
static int nhandles;
static uint8_t *allocs[512];
static int nallocs;

static void *xalloc(size_t n) {
    void *p = malloc(n ? n : 1);
    if (p == NULL) { fprintf(stderr, "out of memory\n"); exit(3); }
    if (nallocs < (int)(sizeof allocs / sizeof allocs[0])) allocs[nallocs++] = p;
    return p;
}
static void free_all(void) {
    int i;
    for (i = 0; i < nallocs; i++) free(allocs[i]);
    nallocs = 0;
    nhandles = 0;
}

static const char *find(const struct kase *k, int step, const char *name) {
    char key[160];
    int i;
    snprintf(key, sizeof key, "arg.%d.%s", step, name);
    for (i = 0; i < k->nkv; i++) if (strcmp(k->kv[i].key, key) == 0) return k->kv[i].val;
    return NULL;
}
static void set_na(struct res *r, const char *why) {
    if (!r->na) { r->na = 1; snprintf(r->na_why, sizeof r->na_why, "%s", why); }
}
static long long get_int(const struct kase *k, int step, const char *name, struct res *r) {
    const char *v = find(k, step, name);
    if (v == NULL || strncmp(v, "int:", 4) != 0) { set_na(r, "missing-int"); return 0; }
    return strtoll(v + 4, NULL, 10);
}
static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}
static void *get_handle(int step, const char *name) {
    int i;
    for (i = 0; i < nhandles; i++)
        if (handles[i].step == step && strcmp(handles[i].name, name) == 0) return handles[i].p;
    return NULL;
}
static void put_handle(int step, const char *name, void *p) {
    if (nhandles < (int)(sizeof handles / sizeof handles[0])) {
        handles[nhandles].step = step; handles[nhandles].name = name; handles[nhandles].p = p; nhandles++;
    }
}
/* An input buffer: hex:<bytes>, null:<length> (NULL pointer), or absent (NULL, 0). */
static struct buf get_buf(const struct kase *k, int step, const char *name, struct res *r) {
    struct buf b = {NULL, 0, 0};
    const char *v = find(k, step, name);
    if (v == NULL) { b.null = 1; return b; }                  /* not given: NULL, 0 */
    if (strncmp(v, "null:", 5) == 0) { b.null = 1; b.n = (size_t)strtoull(v + 5, NULL, 10); return b; }
    if (strncmp(v, "hex:", 4) == 0) {
        size_t n = strlen(v + 4) / 2, i;
        b.p = (uint8_t *)xalloc(n);
        for (i = 0; i < n; i++) b.p[i] = (uint8_t)(hexval(v[4 + 2 * i]) << 4 | hexval(v[5 + 2 * i]));
        b.n = n;
        return b;
    }
    set_na(r, "bad-buffer");
    return b;
}
/* A structure: ref:<step>.<name> -> an earlier output, null:0 -> NULL, otherwise fresh storage
 * (zeroed) that the fields set from arg.<step>.<name>.<field> lines. */
static void *get_struct(const struct kase *k, int step, const char *name, size_t size, int *fresh) {
    const char *v = find(k, step, name);
    *fresh = 0;
    if (v != NULL && strncmp(v, "null:", 5) == 0) return NULL;
    if (v != NULL && strncmp(v, "ref:", 4) == 0) {
        int s = atoi(v + 4);
        const char *dot = strchr(v + 4, '.');
        return dot ? get_handle(s, dot + 1) : NULL;
    }
    *fresh = 1;
    {
        void *p = xalloc(size);
        memset(p, 0, size);
        return p;
    }
}
static long long get_field(const struct kase *k, int step, const char *name, const char *field, struct res *r) {
    char key[96];
    snprintf(key, sizeof key, "%s.%s", name, field);
    return get_int(k, step, key, r);
}
/* An output buffer of capacity cap, filled with the sentinel and followed by the guard. With
 * "alias = <name>=<input>" it is the input buffer itself (made large enough). */
static uint8_t *out_alloc(const struct kase *k, struct res *r, const char *name, size_t cap, size_t *lenp,
                          struct buf *inputs[], const char *input_names[], int ninputs) {
    struct outb *o;
    uint8_t *p;
    int i;
    if (r->nout >= MAXOUT) { set_na(r, "too-many-outputs"); return NULL; }
    o = &r->out[r->nout++];
    o->name = name; o->cap = cap; o->alloc = cap; o->lenp = lenp; o->len = cap;
    if (k->alias != NULL) {
        size_t nl = strlen(name);
        if (strncmp(k->alias, name, nl) == 0 && k->alias[nl] == '=') {
            for (i = 0; i < ninputs; i++) {
                if (strcmp(input_names[i], k->alias + nl + 1) == 0) {
                    size_t n = inputs[i]->n > cap ? inputs[i]->n : cap;
                    p = (uint8_t *)xalloc(n + GUARD);
                    memset(p, SENTINEL, n + GUARD);
                    if (inputs[i]->n) memcpy(p, inputs[i]->p, inputs[i]->n);
                    inputs[i]->p = p;
                    o->p = p;
                    o->alloc = n;       /* the output is still cap bytes; the guard follows n */
                    return p;
                }
            }
            set_na(r, "alias-input-not-found");
        }
    }
    p = (uint8_t *)xalloc(cap + GUARD);
    memset(p, SENTINEL, cap + GUARD);
    o->p = p;
    return p;
}

static void print_hex(const uint8_t *p, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) printf("%02x", p[i]);
}

static void report_outputs(struct res *r, int ok) {
    int i;
    for (i = 0; i < r->nout; i++) {
        struct outb *o = &r->out[i];
        size_t j, n = o->lenp ? *o->lenp : o->cap;
        int guard_ok = 1, zero = 1, untouched = 1;
        if (o->p == NULL) continue;
        for (j = 0; j < GUARD; j++) if (o->p[o->alloc + j] != SENTINEL) guard_ok = 0;
        for (j = 0; j < o->cap; j++) {
            if (o->p[j] != 0) zero = 0;
            if (o->p[j] != SENTINEL) untouched = 0;
        }
        if (!guard_ok) printf(" state.%s=overflow", o->name);
        if (ok) {
            if (n > o->cap) { printf(" state.%s=overflow", o->name); n = o->cap; }
            printf(" out.%s=", o->name);
            print_hex(o->p, n);
        } else if (guard_ok) {
            printf(" state.%s=%s", o->name, zero ? "zero" : untouched ? "untouched" : "dirty");
        }
    }
}

/* the generated part: call_<function>() and dispatch() */
#include "dispatch.inc"

static char *trim(char *s) {
    char *e;
    while (*s == ' ' || *s == '\t') s++;
    e = s + strlen(s);
    while (e > s && (e[-1] == '\n' || e[-1] == '\r' || e[-1] == ' ')) *--e = 0;
    return s;
}

static void run_case(struct kase *k) {
    int s;
    char verdicts[MAXSTEPS][48];
    struct res r;
    printf("begin %d\n", k->id);
    fflush(stdout);
    for (s = 0; s < k->steps && s < MAXSTEPS; s++) {
        const char *fn;
        char key[32];
        int i;
        snprintf(key, sizeof key, "call.%d", s);
        fn = NULL;
        for (i = 0; i < k->nkv; i++) if (strcmp(k->kv[i].key, key) == 0) fn = k->kv[i].val;
        memset(&r, 0, sizeof r);
        if (fn == NULL || !dispatch(fn, k, s, &r)) set_na(&r, "no-adapter");
        if (r.na) snprintf(verdicts[s], sizeof verdicts[s], "na:%s", r.na_why);
        else snprintf(verdicts[s], sizeof verdicts[s], "%s", r.verdict);
        if (s + 1 < k->steps && r.na) { s++; break; }
        if (s + 1 < k->steps) continue;
    }
    printf("case=%d steps=", k->id);
    {
        int i;
        for (i = 0; i < s; i++) printf("%s%s", i ? "," : "", verdicts[i]);
    }
    if (!r.na) report_outputs(&r, strcmp(r.verdict, "ok") == 0 || strncmp(r.verdict, "value:", 6) == 0);
    printf("\n");
    fflush(stdout);
    free_all();
}

int main(int argc, char **argv) {
    FILE *f;
    static char line[1 << 22];
    struct kase k;
    int from = argc > 2 ? atoi(argv[2]) : 0, have = 0;
    if (argc < 2) { fprintf(stderr, "usage: misuse_c cases.txt [first-id]\n"); return 2; }
    f = fopen(argv[1], "rb");
    if (f == NULL) { perror(argv[1]); return 2; }
    memset(&k, 0, sizeof k);
    for (;;) {
        char *got = fgets(line, sizeof line, f);
        char *t = got ? trim(line) : NULL;
        if (got == NULL || *t == 0) {
            if (have && k.id >= from) run_case(&k);
            {
                int i;
                for (i = 0; i < k.nkv; i++) { free(k.kv[i].key); free(k.kv[i].val); }
                free(k.alias);
            }
            memset(&k, 0, sizeof k);
            have = 0;
            if (got == NULL) break;
            continue;
        }
        if (*t == '#') continue;
        {
            char *eq = strstr(t, " = ");
            char *key, *val;
            if (eq == NULL) continue;
            *eq = 0;
            key = trim(t);
            val = trim(eq + 3);
            have = 1;
            if (strcmp(key, "case") == 0) k.id = atoi(val);
            else if (strcmp(key, "steps") == 0) k.steps = atoi(val);
            else if (strcmp(key, "alias") == 0) k.alias = strdup(val);
            else if (strncmp(key, "arg.", 4) == 0 || strncmp(key, "call.", 5) == 0) {
                if (k.nkv < MAXKV) {
                    k.kv[k.nkv].key = strdup(key);
                    k.kv[k.nkv].val = strdup(val);
                    k.nkv++;
                }
            }
        }
    }
    fclose(f);
    printf("end\n");
    return 0;
}
