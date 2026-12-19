# nc_hash: SHA-2, SHA-3 and SHAKE

Public hash API of libnewciphers (`include/nc_hash.h`). Own implementation in portable C11
(`nc_hash.c`); nothing is vendored. The copies of SHA-2 and Keccak inside the vendored schemes
stay private to them and are not used or exposed here.

## What is implemented

| Standard | Functions |
|---|---|
| FIPS 180-4 (August 2015) | SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/256 |
| FIPS 202 (August 2015) | SHA3-224, SHA3-256, SHA3-384, SHA3-512, SHAKE128, SHAKE256 |

- One-shot: `nc_hash_sha224`, `nc_hash_sha256`, `nc_hash_sha384`, `nc_hash_sha512`,
  `nc_hash_sha512_256`, `nc_hash_sha3_224`, `nc_hash_sha3_256`, `nc_hash_sha3_384`,
  `nc_hash_sha3_512`, `nc_hash_shake128`, `nc_hash_shake256`.
- Generic layer by identifier (`nc_hash_id`): `nc_hash_digest_len`, `nc_hash_block_len`,
  `nc_hash_digest`, `nc_hash_xof`.
- Incremental, one context type `nc_hash_ctx` for all eleven functions: `nc_hash_init`,
  `nc_hash_update` (absorb), `nc_hash_final`, `nc_hash_squeeze` (XOFs, repeatable),
  `nc_hash_copy`, `nc_hash_clear`.

`nc_kdf`, and the hybrid KEM, HPKE and key-encoding parts, build on the generic layer.

## Not implemented

SHA-1, SHA-512/224, cSHAKE / KMAC / TupleHash / ParallelHash (SP 800-185), bit-oriented
messages (all lengths are whole bytes), hardware acceleration (SHA-NI, ARMv8 SHA), vectorised
Keccak. The implementation is the plain word-oriented one; it is not tuned for speed.

## Behaviour worth knowing

- `nc_hash_final` wipes the context. A context used for squeezing, or abandoned, must be wiped
  with `nc_hash_clear`. A wiped context is rejected by every function except `nc_hash_init`.
- The digest length of the XOFs is reported as 0; `nc_hash_digest` / `nc_hash_final` refuse an
  XOF, `nc_hash_xof` / `nc_hash_squeeze` refuse a fixed-length hash.
- One-shot output may overlap the input.
- Message length limits of FIPS 180-4 (2^64 - 1 bits for SHA-224/256, 2^128 - 1 bits for the
  SHA-512 family) are not checked; they cannot be reached.
- The length lookups return `size_t`, not a status code (the one exception to "functions
  return 0 on success").

## Constant time

SHA-2 uses additions, rotations and boolean operations on words; Keccak uses XOR, AND, NOT and
rotations. There is no table lookup with a data-dependent index (the round constants and the
rho/pi tables are indexed by the round or lane number) and no data-dependent branch. Control
flow depends on the input and output lengths and on the algorithm identifier, which are public.
Message schedules, working variables and the Keccak column sums are wiped with `nc_memzero`.

`tests/ct/ct_check.c` has the target `hash` (every function, one-shot and incremental, on
input marked secret). It was run on 2026-12-19 under Valgrind 3.20 on Linux (library built with
`-O2 -g` and `NC_CT_TESTING`, normal mode): 0 contexts with GCC 12.5 and with clang 22.1. Strict
and audit modes were not run, and there is no dudect target for `nc_hash` alone.

## Tests

`tests/test_hash.c`, vectors in `tests/kat/hash/` (see the README there for sources and the
trimming rule):

- NIST CAVP ShortMsg and LongMsg files for the nine hash functions (one-shot, by identifier,
  incremental with two chunk patterns), and their Monte Carlo files.
- NIST CAVP SHAKE128/256 ShortMsg, LongMsg, VariableOut and Monte Carlo files (also squeezed
  in pieces).
- One million `a` for the eight functions with a published value.
- Incremental against one-shot for 34 chunk sizes at all lengths within 20 bytes of 0, 1, 2
  and 3 blocks, for every function.
- Context copy (also in the middle of squeezing), wiping by `final` and `clear`, in-place and
  overlapping output, NULL arguments, unknown identifiers, wrong call order.

Tools: `tools/prep_vectors.py` (copies and trims the CAVP files), `tools/million_a.py`.
