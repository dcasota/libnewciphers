/* libnewciphers - nc_keys: algorithm identifier table */
#include <string.h>
#include "nc_keys.h"

/* Size checks against the scheme headers: macros only, nothing of the schemes is linked. */
#define NC_KEYS_ALG_SIZE_CHECKS
#include "nc_mlkem.h"
#include "nc_mldsa.h"
#include "nc_slhdsa.h"
#include "nc_hqc.h"
#include "nc_faest.h"
#include "nc_mayo.h"
#include "nc_uov.h"
#include "nc_qruov.h"
#include "nc_snova.h"
#include "nc_mqom.h"
#include "nc_sdith.h"
#include "nc_sqisign.h"

#include "nc_keys_alg_table.inc"

const nc_keys_alg_info *nc_keys_alg_at(size_t index)
{
    return index < NC_KEYS_ALG_COUNT ? &NC_KEYS_ALGS[index] : NULL;
}

const nc_keys_alg_info *nc_keys_alg_get(nc_keys_alg alg)
{
    size_t i;
    for (i = 0; i < NC_KEYS_ALG_COUNT; i++)
        if (NC_KEYS_ALGS[i].id == alg) return &NC_KEYS_ALGS[i];
    return NULL;
}

nc_keys_alg nc_keys_alg_from_name(const char *name)
{
    size_t i;
    if (name == NULL) return NC_KEYS_ALG_NONE;
    for (i = 0; i < NC_KEYS_ALG_COUNT; i++) {
        const nc_keys_alg_info *a = &NC_KEYS_ALGS[i];
        if (!strcmp(name, a->name) || (a->std_name != NULL && !strcmp(name, a->std_name))) return a->id;
    }
    return NC_KEYS_ALG_NONE;
}

nc_keys_alg nc_keys_alg_from_oid(const uint8_t *oid, size_t oid_len)
{
    size_t i;
    if (oid == NULL || oid_len == 0) return NC_KEYS_ALG_NONE;
    for (i = 0; i < NC_KEYS_ALG_COUNT; i++) {
        const nc_keys_alg_info *a = &NC_KEYS_ALGS[i];
        /* object identifiers are public: memcmp is fine */
        if (a->oid != NULL && a->oid_len == oid_len && !memcmp(a->oid, oid, oid_len)) return a->id;
    }
    return NC_KEYS_ALG_NONE;
}
