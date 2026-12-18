#ifndef LINSYS_H
#define LINSYS_H

#include <stdint.h>
#include "qruov.h"

/*
 * libnewciphers: constant-time layout. Upstream kept an array of row pointers and swapped
 * pointers (secret-dependent addresses); here the rows of `mat` are swapped physically with
 * masks, so physical row k == upstream eqn[k] and orig[k] == eqn[k]->original_row_id.
 * Only `rank` is public (declassified, see linsys.c); index[] / orig[] / mat stay secret.
 */
typedef struct {
    uint8_t *mat;                                 /* QRUOV_m x QRUOV_m, row-permuted in place */
    uint8_t orig[QRUOV_m];
    uint8_t consistency_cache[QRUOV_m * QRUOV_m];
    uint8_t index[QRUOV_m];
    int rank;
    int has_consistency_cache;
} linsys_echelon;

void linsys_lu_decompose(uint8_t *mat, linsys_echelon *echelon);
int linsys_check_consistency(linsys_echelon *echelon, const uint8_t *b);
void linsys_prepare_consistency(linsys_echelon *echelon, const uint8_t *u, uint8_t *rhs);
int linsys_check_prepared_consistency(linsys_echelon *echelon, const uint8_t *rhs, const uint8_t *t);
void linsys_sample_solution(const linsys_echelon *echelon, const uint8_t *b, const uint8_t *free_x, uint8_t *x);

#endif // LINSYS_H
