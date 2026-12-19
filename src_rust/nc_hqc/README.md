# nc_hqc

Native Rust port of `../../src/hqc`: HQC (Hamming Quasi-Cyclic), the code-based KEM selected by
NIST in March 2025 (draft FIPS 207). The C library vendors the official HQC reference
implementation v5.1.1 (2025+ specification with the 32-byte decapsulation key seed); this crate
ports its portable `ref` code. No FFI, `#![forbid(unsafe_code)]`, depends only on `nc_common`
(SHA-3, SHAKE256, `randombytes`).

## Ported (all parameter sets of `include/nc_hqc.h`)

| Module | NIST level | `PUBLICKEYBYTES` | `SECRETKEYBYTES` | `CIPHERTEXTBYTES` | `BYTES` |
|---|---|---|---|---|---|
| `nc_hqc::hqc_1` | 1 | 2241 | 32 | 4433 | 32 |
| `nc_hqc::hqc_3` | 3 | 4514 | 32 | 8978 | 32 |
| `nc_hqc::hqc_5` | 5 | 7237 | 32 | 14421 | 32 |

Each module has `keypair() -> Result<(pk, sk), NcError>`, `encaps(pk) -> Result<(ct, ss), NcError>`
and `decaps(ct, sk) -> Result<ss, NcError>`. `keypair` asks `nc_common::randombytes` for 32
bytes; `encaps` asks for k bytes (16, 24 or 32) and then for 16 bytes, in two calls like the C
code, so the outputs match for the same random bytes. `decaps` uses implicit rejection: an
invalid ciphertext of the right length gives a pseudorandom shared secret, not an error. A public
key, ciphertext or secret key of the wrong length gives `NcError::InvalidLength` (the C API has
no lengths).

## Layout

`params.rs` (the three parameter sets), `gf.rs` (GF(2^8)), `gf2x.rs` (multiplication modulo
X^n - 1, Karatsuba over a masked schoolbook multiplication), `vector.rs` (sampling, comparison),
`reed_solomon.rs`, `reed_muller.rs`, `symmetric.rs` (XOF and the hashes G, H, I, J), `kem.rs`
(concatenated code, HQC-PKE, HQC-KEM). One generic implementation takes the parameter set as a
value (C compiles the sources three times).

The constant tables of the C headers (`gf_exp`, `RS_POLY_COEFS`, `alpha_ij_pow`,
`eval_alpha_pow`) are not copied. They are public powers of the primitive element and are
computed once per parameter set; a test compares every entry with the C headers.

## Constant time

The port keeps the constant-time structure of the C code:

- `vect_generate_random_supports1` (secret `x`, `y`; key generation and the expansion of the key
  seed in decapsulation) is the constant-time form that libnewciphers gave the upstream sampler:
  every draw scans all slots with masks, and the number of draws is fixed (`count * weight + 64`;
  key generation samples `y` and `x` with one call, `vect_sample_fixed_weight1_pair`). A
  completion loop keeps the result identical to upstream for every seed; it runs with probability
  below 2^-256, and its exit flag is the only declassified value. See `../../src/hqc/README.md`.
- `vect_generate_random_support2` (message-derived `r1`, `r2`, `e`) is the fixed-iteration
  sampler of HQC v5.
- `vect_write_support_to_vector` visits every word of the vector for every support element and
  ORs the bit in under a mask; no memory index depends on a secret position.
- GF(2^8) and GF(2)[X] multiplications are masked carry-less multiplications; reduction modulo n
  is Barrett (no division on secrets); the Reed-Solomon and Reed-Muller decoders run a fixed
  number of steps with masked updates; the choice between the real key and the rejection key is
  a masked selection.
- Where the C code hides a mask or a loop index with `CT_OPAQUE` (or `volatile`), the Rust code
  uses `nc_common::ct::value_barrier_*`. The masks of the schoolbook multiplication and of the
  second sampler also pass through the barrier (the C code has none there).

The barrier is `std::hint::black_box`, a best-effort barrier, and secret temporaries are wiped
with the best-effort `nc_common::ct::memzero` / `wipe`. The Rust port has NOT been checked with
Valgrind or dudect (the C code was, with `tests/ct/ct_check`).

## Tests (`cargo test --release -p nc_hqc`): all pass

Known-answer test as in `../../tests/test_hqc.c`: the NIST AES-256 CTR_DRBG seeded with
00..2F gives 100 seeds; for each seed `keypair`, `encaps` and `decaps` run under the DRBG.

| Set | Field by field against `../../tests/kat/hqc/PQCkemKAT_32_hqc-<n>.rsp` | SHA-256 of the regenerated 100-vector `.rsp` against the upstream file |
|---|---|---|
| HQC-1 | 5 of 5 (seed, pk, sk, ct, ss) | matches |
| HQC-3 | 5 of 5 | matches |
| HQC-5 | 5 of 5 | matches |

The KAT files in the repository hold the first 5 of the 100 upstream vectors. The other 95 are
covered by the digest of the full upstream file; the test reads that reference digest from
`tests/test_hqc.c` and does not contain it.

Also: round trips with tampered ciphertexts (in `u`, `v` and the salt) and wrong keys; length
checks; the `randombytes` request pattern; RNG failure on every request; all three sets on a
thread with a 128 KiB stack (all vectors are on the heap); the computed tables against the C headers; GF(2^8)
against a bit-by-bit model (all 65536 products, all inverses); Reed-Solomon decoding with 0 to t
injected errors; the concatenated code with noise and t destroyed blocks; multiplication modulo
X^n - 1 against a bit-by-bit model.

The whole test file runs in about 20 to 30 seconds in a release build on a loaded machine (HQC-5
takes most of it).

## Not ported

The AVX2 implementation (not in the C library either). Deterministic entry points with explicit
seeds are internal, as in C.
