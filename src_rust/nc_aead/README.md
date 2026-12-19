# nc_aead (Rust)

Native Rust port of `src/aead` of libnewciphers (C API: `include/nc_aead.h`). No FFI,
`#![forbid(unsafe_code)]`, depends only on `nc_common`. See `src/aead/README.md` for the full
description, the limits and their sources; this file lists what differs.

## What is ported

Everything the C header exposes:

- AES-GCM (NIST SP 800-38D), AES-128/192/256, AES-256-GCM as the default choice:
  `aead_aes_gcm_encrypt`, `aead_aes_gcm_decrypt`, `..._in_place`, the any-IV-length forms
  `aead_aes_gcm_encrypt_iv`, `aead_aes_gcm_decrypt_iv`, `..._iv_in_place`, and the combined form
  `aead_aes_gcm_seal` / `aead_aes_gcm_open` (`ciphertext || tag`). The tag length is the length of
  the `tag` slice (12..=16).
- ChaCha20-Poly1305 (RFC 8439): `aead_chacha20_poly1305_encrypt` / `_decrypt` / `_in_place` /
  `_seal` / `_open`, the raw `aead_chacha20_xor` and the one-time MAC `aead_poly1305` (both with
  sharp edges; read their documentation).
- AES Key Wrap (SP 800-38F): `aead_aes_kw_wrap` / `aead_aes_kw_unwrap` (RFC 3394),
  `aead_aes_kwp_wrap` / `aead_aes_kwp_unwrap` (RFC 5649), `aes_kwp_ctbytes`.
- Nonce helper: `NonceGen` (`init_deterministic`, `init_random`, `next`), the free functions
  `aead_noncegen_*`, and `aead_random_nonce`.

Not implemented, as in C: AES-GCM-SIV (RFC 8452), XChaCha20-Poly1305, incremental interfaces.

**Nonce reuse with the same key is catastrophic for both AEADs** and is the caller's
responsibility unless a `NonceGen` is used (one per key). A random generator refuses after 2^32
nonces, a deterministic one after 2^64 - 1.

## Differences from C

- Lengths are slice lengths. Wrong lengths give `NcError::InvalidLength`, a failed tag or
  integrity check gives `NcError::VerificationFailed`, a nonce generator at its limit gives
  `NcError::InvalidInput`, an RNG failure `NcError::Rng`.
- The ChaCha20-Poly1305 functions take the nonce as a slice and reject any length other than 12,
  so the nine Wycheproof "invalid nonce size" tests are run (in C they cannot be expressed).
- `seal`, `open`, `wrap` and `unwrap` return a `Vec<u8>`; on failure no plaintext is returned and
  the working copy is wiped. The slice-based decrypt functions zero the output on failure.
- AES is `nc_common::aes` (bitsliced, eight blocks per pass); GHASH is the same
  integer-multiplication carry-less multiplication as the C library's portable code, with the
  bit-by-bit version behind the cargo feature `ghash-bitwise` (the counterpart of
  `NC_AEAD_GHASH_BITWISE`).
- **No hardware backend.** AES-NI, PCLMULQDQ and the ARMv8 Cryptography Extensions are reachable
  in Rust only through intrinsics, which need `unsafe`; the crate forbids it. The Rust port is
  always the portable code.

## Speed

`cargo run --release -p nc_aead --example bench` (rustc 1.97, x86-64, one core of a shared
machine under load):

| Operation | Speed |
|---|---|
| AES-128-GCM encrypt, 64 KiB | 32 MB/s |
| AES-256-GCM encrypt, 64 KiB | 22 MB/s |
| AES-256-GCM encrypt, 1 KiB | 18 MB/s |
| GHASH alone (AAD only) | 155 MB/s (`ghash-bitwise`: 10 MB/s) |
| ChaCha20-Poly1305 encrypt, 64 KiB | 162 MB/s |
| AES-256-KW wrap of a 32-byte key | 116 us |

AES-GCM is limited by `nc_common::aes` (GHASH is seven times faster than the whole), and key
wrapping by its cost for a single block and for the key schedule. Both would need work in
`nc_common`, which this crate does not own.

## Constant time

Same structure as the portable C code: GHASH by integer multiplications (`u64::wrapping_mul`;
the same assumption as in C, that the CPU's multiplier is constant-time, which holds on x86-64 and
ARMv8-A; otherwise use the feature `ghash-bitwise`: masked 128-step GHASH with
`value_barrier_u64` on every mask),
26-bit-limb Poly1305 with a masked final reduction, `ct_eq` / `ct_eq_bit` for tags and
initial values, the KWP padding check with an index mask instead of a length-bounded loop.
Declassification points are commented `// public: ...`. Secret temporaries are wiped with
`nc_common::ct::memzero` / `wipe` (best effort: Rust may leave copies of moved values).
**The Rust port has NOT been checked with Valgrind or dudect.**

## Tests

`tests/kat.rs` reads the vectors of `tests/kat/aead/` (the same files as the C test): NIST CAVP
GCM (6 x 1125), the 18 McGrew-Viega test cases, RFC 8439 (28), RFC 3394 / RFC 5649 (8), NIST
CAVP KW / KWP (12 x 100), Wycheproof `aes_gcm_test` (316), `chacha20_poly1305_test` (325),
`aes_wrap_test` (165), `aes_kwp_test` (254); round trips, tampering with every tag bit and
ciphertext / AAD / nonce byte and every bit of wrapped keys, parameter checks, nonce generators
including RNG failure (`set_randombytes_try_hook`). Unit tests in `src/gcm.rs` and
`src/chacha.rs` check the length-limit predicates (a 64 GiB slice cannot be built in a test) and
the two GHASH multiplications against each other (20000 random and special inputs). The whole
suite also passes with `--features ghash-bitwise`.

    cd src_rust && CARGO_TARGET_DIR=<dir outside the repository> cargo test -p nc_aead -j2 --release
