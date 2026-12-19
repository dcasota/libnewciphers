# nc_qruov: QR-UOV in Rust

Native Rust port of `../../src/qruov` (QR-UOV round-3 reference implementation with the
constant-time fixes and the leak-free signing of libnewciphers). Safe Rust only
(`#![forbid(unsafe_code)]`), no FFI, depends only on `nc_common`.

## What is ported

| Module | C suffix | (q, L, v, m) | pk | sk | sig |
|---|---|---|---:|---:|---:|
| `qruov_1q127l3_aes` / `_shake` | `1q127l3_aes` / `_shake` | 127, 3, 156, 54 | 24,256 | 32 | 200 |
| `qruov_1q127l10_aes` / `_shake` | `1q127l10_aes` / `_shake` | 127, 10, 540, 60 | 11,041 | 32 | 541 |
| `qruov_1q31l3_aes` / `_shake` | `1q31l3_aes` / `_shake` | 31, 3, 165, 60 | 23,641 | 32 | 157 |
| `qruov_1q31l10_aes` / `_shake` | `1q31l10_aes` / `_shake` | 31, 10, 600, 70 | 12,266 | 32 | 435 |
| `qruov_1q7l10_aes` / `_shake` | `1q7l10_aes` / `_shake` | 7, 10, 740, 100 | 20,641 | 32 | 331 |
| `qruov_3q127l3_aes` / `_shake` | `3q127l3_aes` / `_shake` | 127, 3, 228, 78 | 71,884 | 32 | 292 |
| `qruov_3q127l10_aes` / `_shake` | `3q127l10_aes` / `_shake` | 127, 10, 820, 90 | 35,454 | 32 | 821 |
| `qruov_3q31l3_aes` / `_shake` | `3q31l3_aes` / `_shake` | 31, 3, 246, 87 | 70,976 | 32 | 233 |
| `qruov_3q31l10_aes` / `_shake` | `3q31l10_aes` / `_shake` | 31, 10, 890, 100 | 34,391 | 32 | 643 |
| `qruov_3q7l10_aes` / `_shake` | `3q7l10_aes` / `_shake` | 7, 10, 1100, 140 | 55,141 | 32 | 489 |
| `qruov_5q127l3_aes` / `_shake` | `5q127l3_aes` / `_shake` | 127, 3, 306, 105 | 173,660 | 32 | 392 |
| `qruov_5q127l10_aes` / `_shake` | `5q127l10_aes` / `_shake` | 127, 10, 1040, 110 | 63,541 | 32 | 1,039 |
| `qruov_5q31l3_aes` / `_shake` | `5q31l3_aes` / `_shake` | 31, 3, 324, 114 | 158,405 | 32 | 306 |
| `qruov_5q31l10_aes` / `_shake` | `5q31l10_aes` / `_shake` | 31, 10, 1120, 120 | 58,516 | 32 | 807 |
| `qruov_5q7l10_aes` / `_shake` | `5q7l10_aes` / `_shake` | 7, 10, 1490, 190 | 135,391 | 32 | 662 |

All thirty sets of `include/nc_qruov.h` (the fifteen parameter sets of the round-3 specification,
NIST categories 1, 3 and 5, each with both PRGs; the salt is 16, 24 or 32 bytes). The C suffixes start with a digit, which is not a valid
Rust identifier, so the modules carry the prefix `qruov_` (the only naming deviation).
Each module offers `keypair()`, `sign(msg, sk)`, `verify(sig, msg, pk)`, `sign_leak_free`,
`sign_spec_compat`, and the constants `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `BYTES`, `ALGNAME`.
One implementation is generic over the trait `params::Params` (associated constants for
`q, L, v, m, fc, fc0, fe`, the `tau` table and the PRG), so every set is monomorphized from the
same code. `_aes` expands the public seed with AES-128-CTR (nonce `0^6 || index`, 64-bit
big-endian block counter), `_shake` with SHAKE128.

## The two signing procedures

| | default build | `--features spec-compat` |
|---|---|---|
| `sign` | leak-free | spec-exact |
| `sign_leak_free` | leak-free | leak-free |
| `sign_spec_compat` | spec-exact | spec-exact |

- **Leak-free** (default, as in the C library): after the constant-time LU decomposition only
  the bit `rank == m` is made public. If it is 0 the vinegar is discarded (never output) and a
  fresh `seed_y` is drawn, at most 64 times. With full rank the first salt is always accepted.
  The signatures are ordinary QR-UOV signatures and verify with the unchanged verifier, but for
  inputs whose first vinegar gives a rank-deficient system they differ from the official KAT.
- **Spec-exact** (`NC_QRUOV_SPEC_COMPAT` in C): the round-3 procedure. A rank-deficient system
  (down to `m - delta`) is kept and salts are tried until the target is consistent. This
  reproduces the official KATs byte for byte; the rank and the number of salts tried leak
  through timing.

Key generation and verification are identical in both modes.

## Differences from the C library

- `P3` is packed/unpacked in one piece instead of in chunks of 8 equations (a chunk is a whole
  number of bytes, so the encoding is the same). `verify` returns `false` at once for a
  malformed `P3` or signature encoding; the C code reaches the same verdict.
- Heap buffers instead of stack arrays; buffers are `Vec<u8>` / slices and wrong lengths are
  reported (`NcError::InvalidLength` from `sign`, `false` from `verify`).
- `randombytes` failures are returned as `NcError::Rng` (the C code aborts).

## Constant time

The constant-time rewrite of the C library is ported line by line: Barrett reduction with one
masked correction (no `%`), inversion as `a^(q-2)` with a fixed chain, the LU decomposition
with a secret running rank and masked pivot search / row swap / normalisation / elimination,
masked gathers and scatters in the forward and back substitution, branch-free
`canonicalize_s`. Declassified values (each marked `// public: ...`):

- `seed_pk` (part of the public key);
- the rejection flags of the branching rejection sampler, which is used on public data only
  (public-key expansion, message hash). Everything derived from a secret seed (the secret matrix
  from `seed_sk`, the vinegar, the free oil variables) goes through `rejection_sample_ct`, a
  sorting-network implementation without data-dependent branches, indices or loop counts that
  gives the same bytes (`fastop_rejection_sample_ct` of the C library; before, the number and
  positions of the rejected bytes of the secret-key expansion were visible through timing);
- default mode: the single bit `rank == m`;
- spec-exact mode only: the rank and the per-salt consistency verdict.

Secret temporaries are wiped with `nc_common::ct`.

**The Rust port has NOT been checked with Valgrind or dudect.** Wiping and value barriers rely
on `std::hint::black_box`, which is best effort.

## Tests

`CARGO_TARGET_DIR=target-mv cargo test -j 2 --release -p nc_qruov` (from `src_rust/`), about
2.5 to 3 minutes (the q = 7, L = 10 sets dominate). The same tests run with
`--features spec-compat`.

- **Full KAT, the 10 level-1 sets, 100 vectors each (1000 vectors)**, same procedure as
  `tests/test_qruov.c` built with `NC_QRUOV_SPEC_COMPAT`: the complete `PQCsignKAT_32.rsp` is
  regenerated in memory (key generation, `sign_spec_compat`, `sm = sig || msg`, verification),
  hashed with SHA-256 and compared with the digest in upstream's
  `tests/kat/qruov/KAT_SHA256SUMS.txt` (read from that file at test time). **All 10 digests match.**
- **The 20 level-3 and level-5 sets**: by default the first official vector (pk, sk, sm) is compared
  with `tests/kat/qruov/nc_qruov_first_vectors.h` (SHA-256 per field of the first three official
  vectors; written and re-checked by the C test); with `NC_FULL_KAT=1` all 100 vectors are run (done once for all 30 sets: all 3000 vectors match the official digests, about 20 minutes)
  against the official digest. The first three vectors of the level-1 sets are compared with the
  table too.
- Unit tests of the constant-time rejection sampler against the branching one (q = 7, 31, 127;
  rejection rates 0 to 100 %, all shapes up to 64 bytes and the real shapes) and of the sorting
  network against `sort_unstable`.
- The largest sets on a thread with a 256 KB stack.
- Leak-free against spec-exact signer, 40 signatures per set with the same random bytes:
  whenever no vinegar was resampled (three `randombytes` calls) the two signatures are
  identical, otherwise the leak-free one differs; all verify. Resampled in the last run:
  0 to 2 of 40 for q = 127 and q = 31, 9 of 40 for q = 7.
- `sign` equals the signer selected by the feature.
- `rng_failure`: a failing RNG (`nc_common::set_randombytes_try_hook`) makes `keypair` (one request)
  and `sign` / `sign_leak_free` / `sign_spec_compat` (three requests, plus one per resampled
  vinegar) return `NcError::Rng`, whichever request fails: all 30 sets for the first three
  requests, 1q127l3 and 1q7l10 with real keys, 1q7l10 also for the resampling request.
- Round trip x5 per set with modified message, modified signature, short signature, modified
  public seed, wrong key lengths (the checks of `tests/test_qruov.c`, which is what the C test
  runs in the default leak-free build).
