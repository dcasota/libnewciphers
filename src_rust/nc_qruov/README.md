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

All ten sets of `include/nc_qruov.h`. The C suffixes start with a digit, which is not a valid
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
- the 1-bit rejection flags of the rejection sampler (never a sampled value);
- default mode: the single bit `rank == m`;
- spec-exact mode only: the rank and the per-salt consistency verdict.

Secret temporaries are wiped with `nc_common::ct`.

**The Rust port has NOT been checked with Valgrind or dudect.** Wiping and value barriers rely
on `std::hint::black_box`, which is best effort.

## Tests

`CARGO_TARGET_DIR=target-mv cargo test -j 2 --release -p nc_qruov` (from `src_rust/`), about
2.5 to 3 minutes (the q = 7, L = 10 sets dominate). The same tests run with
`--features spec-compat`.

- **Full KAT, all 10 sets, 100 vectors each (1000 vectors)**, same procedure as
  `tests/test_qruov.c` built with `NC_QRUOV_SPEC_COMPAT`: the complete `PQCsignKAT_32.rsp` is
  regenerated in memory (key generation, `sign_spec_compat`, `sm = sig || msg`, verification),
  hashed with SHA-256 and compared with the digest in upstream's
  `tests/kat/qruov/KAT_SHA256SUMS.txt` (read from that file at test time). This proves key
  generation, spec-exact signing and verification bit for bit. **All 10 digests match**, in the
  default build and with `--features spec-compat`.
- Leak-free against spec-exact signer, 40 signatures per set with the same random bytes:
  whenever no vinegar was resampled (three `randombytes` calls) the two signatures are
  identical, otherwise the leak-free one differs; all verify. Resampled in the last run:
  0 to 2 of 40 for q = 127 and q = 31, 9 of 40 for q = 7.
- `sign` equals the signer selected by the feature.
- Round trip x5 per set with modified message, modified signature, short signature, modified
  public seed, wrong key lengths (the checks of `tests/test_qruov.c`, which is what the C test
  runs in the default leak-free build).
