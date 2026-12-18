# HAWK in libnewciphers

HAWK is a hash-then-sign lattice signature based on the (module) lattice isomorphism problem.

> **Status warning.** HAWK advanced to round 3 of NIST's Additional PQC Signatures
> (NIST IR 8610, 14 May 2026), but on **29 July 2026 the authors withdrew it** from the
> process after a new attack roughly halving the lattice-reduction block size needed for
> key recovery (see https://hawk-sign.info). No round-3 "tweaked" package was published.
> The parameters below are therefore **no longer believed to meet their claimed security
> levels**. Kept here for research/interop only.

## Upstream

- Site: https://hawk-sign.info
- Code: https://github.com/hawk-sign/dev, commit `ac3a98c3107ea030cc18fb2afef7f5655c588138`
  ("Initial commit", 2023-05-30), files from `src/` copied unmodified into `upstream/`.
- That commit is the code base of the official NIST submission packages; it reproduces the
  KAT files of the **round-2 package** (https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/round-2/submission-pkg/hawk-submission-round2.zip,
  spec v1.1; its KAT files are byte-identical to round 1).
- Not used: the later dev commit `1b9fef5` (2025-07-04, "Update keygen with new ntrugen
  code"). It changes key generation output, so it does **not** reproduce the official KATs.
- License: MIT (`LICENSE.txt`, "Copyright (c) 2022 Hawk Project"). The test-only NIST
  CTR_DRBG (`tests/kat/hawk/nist_rng.c`, `rng.h`) is the NIST code as modified upstream
  (`extra/rng.c`) with a built-in portable AES-256, no OpenSSL; NIST notice kept intact.

## Parameter sets

| API prefix       | Level | pk (B) | sk (B) | sig (B, fixed) |
|------------------|-------|--------|--------|----------------|
| `nc_hawk_512_`   | I     | 1024   | 184    | 555            |
| `nc_hawk_1024_`  | V     | 2440   | 360    | 1221           |

Both share one set of objects (upstream takes the degree `logn` at runtime). The
challenge set Hawk-256 is not exposed.

## Changes / integration notes

- `nc_hawk.c`: wrapper (from upstream `extra/api.c`) giving the detached-signature API of
  `include/nc_hawk.h`; randomness comes from `nc_randombytes()` (RNG failure -> error).
  Temporary buffers are on the stack (about 22 KiB for HAWK-1024 keygen).
- `nc_hawk_namespace.h` (force-included): `HAWK_PREFIX=nc_hawk` (upstream's own prefixing,
  also covers the NTRUGEN code as `nc_hawk_ntrugen_*`), plus `#define`s for the upstream
  public functions and SHA-3/SHAKE functions that are not covered by it.
- `HAWK_AVX2=0` / `NTRUGEN_AVX2=0`: portable code path only. No floating point is used
  (keygen uses fixed-point arithmetic). No `long`-size assumptions (fine on LLP64 MinGW).
- On 64-bit MinGW the target is compiled with `-mcmodel=small` so that no global
  `.refptr.*` stubs appear in the archive.
- Upstream sources are unmodified.

## Tests / KAT status

`tests/test_hawk.c`: 10 keygen/sign/verify round-trips per set with tampered message,
signature, length and public key rejection; and the first **10 vectors** of
`PQCsignKAT_184.rsp` (HAWK-512) and `PQCsignKAT_360.rsp` (HAWK-1024) reproduced
bit-exactly (pk, sk, signature) via the NIST AES-256 CTR_DRBG installed with
`nc_randombytes_set_hook()`. Vectors are embedded in `tests/kat/hawk/hawk_kat.h`. **PASS**.
