# ed25519 — Ed25519 (RFC 8032): EdDSA signatures on edwards25519

Target `nc_ed25519`, header `include/nc_ed25519.h`. Standard: **RFC 8032, "Edwards-Curve
Digital Signature Algorithm (EdDSA)", January 2017** (final RFC, nothing provisional),
Sec. 5.1: **Ed25519** (pure), **Ed25519ctx** and **Ed25519ph**. Key encodings (RFC 8410,
OID 1.3.101.112) are in `nc_keys`.

**Ed25519 is not post-quantum.** A quantum computer running Shor's algorithm recovers the
private key from the public key. Use ML-DSA or SLH-DSA where post-quantum security is the
goal; Ed25519 is in this library for what is deployed today (certificates, SSH-style
identities, signed updates) and as the classical partner where two signatures are combined.
It is **not part of CNSA 2.0**.

**Not implemented:** Ed448 and Ed448ph; batch verification; a digest-input form of Ed25519ph
(the functions take the message and hash it themselves); an expanded-key or key-pair form of
the private key; conversion between Ed25519 and X25519 keys; hybrid or composite signatures;
X.509. The OpenSSL provider and the rustls integration of this repository do not offer
Ed25519 (see the end of this page).

## API

Return value 0 (`NC_OK`) on success, non-zero (`NC_ERR`) on failure; a signature that does
not verify is `NC_ERR`. A NULL argument gives `NC_ERR`; a message or context pointer may be
NULL when its length is 0.

| Function | What it does |
|---|---|
| `nc_ed25519_keypair(pk, sk)` | `sk` = 32 bytes from `nc_randombytes()` (the seed), `pk` = its public key. RNG failure: `NC_ERR`, `pk` and `sk` zeroed. `pk == sk` is refused. |
| `nc_ed25519_keypair_derand(pk, sk, seed)` | The same from a given 32-byte seed, without randomness: `sk` = `seed` (may be the same pointer). |
| `nc_ed25519_public_from_private(pk, sk)` | RFC 8032 Sec. 5.1.5: `h = SHA-512(sk)`, `s` = pruned first half of `h`, `pk` = encoding of `[s]B`. `pk` may be `sk`. |
| `nc_ed25519_sign(sig, siglen, m, mlen, sk)` | Ed25519 signature, 64 bytes (`R \|\| S`). `siglen` may be NULL. `sig` is written last and may overlap `m` or `sk`. On failure `sig` is zeroed. |
| `nc_ed25519_verify(sig, siglen, m, mlen, pk)` | `NC_OK` if the signature is valid by the rules below; `siglen != 64` is `NC_ERR`. |
| `nc_ed25519_sign_ctx` / `nc_ed25519_verify_ctx(..., ctx, ctxlen, ...)` | **Ed25519ctx** (phflag 0): with a context of **1 to 255** bytes. An empty context is refused (RFC 8032: "SHOULD NOT be empty"). |
| `nc_ed25519_sign_ph` / `nc_ed25519_verify_ph(..., ctx, ctxlen, ...)` | **Ed25519ph** (phflag 1): the message is hashed with SHA-512 by the function, the digest is signed with the context (**0 to 255** bytes). |

Constants: `NC_ED25519_PUBLICKEYBYTES` 32, `NC_ED25519_SECRETKEYBYTES` 32,
`NC_ED25519_SEEDBYTES` 32, `NC_ED25519_BYTES` 64 (signature), `NC_ED25519_CTX_MAXBYTES` 255.

The three schemes are separated by `dom2` (RFC 8032 Sec. 2: the 32 bytes
`"SigEd25519 no Ed25519 collisions"`, the flag, the context length and the context, hashed in
front of everything; empty for pure Ed25519): a signature of one scheme never verifies under
another, or under another context.

### The private key is the seed

`sk` is the 32-byte seed that RFC 8032 Sec. 5.1.5 calls the private key and RFC 8410 encodes as
`CurvePrivateKey`. Nothing else is accepted: no 64-byte "seed || public key" form as in NaCl,
no expanded scalar.

Every signing call derives the scalar, the prefix **and the public key** from the seed. That
costs one more scalar multiplication per signature (signing does two instead of one), and it
is deliberate: an interface that takes the public key next to the private key lets a caller
sign with a public key that does not belong to it, and two such signatures of one message
reveal the private scalar (the nonce `r` depends only on the prefix and the message, the
challenge `k` also on the public key, so `S1 − S2 = (k1 − k2)·s`). With the seed as the only
input this mistake cannot be made.

### Signing is deterministic

No random number is drawn by the signing functions (RFC 8032: the nonce is
`SHA-512(dom2 || prefix || PH(M))`). The same key and message always give the same signature;
the tests compare signatures byte for byte with the RFC and with OpenSSL. A fault during
signing (a bit flip in the computation of `R` or `k`) can therefore expose the key if the
same message is signed again correctly; fault attacks are out of scope of this library
(`LIMITATIONS.md`).

## Verification rules

A signature `R || S` (64 bytes) on `M` under the public key `A` is accepted **iff all** of the
following hold. The C, Rust and Python implementations apply the same rules and give the
same verdict on every input of the test files.

1. The signature is exactly 64 bytes.
2. **`S < L`** (the group order). A non-canonical `S` is rejected (RFC 8032 Sec. 5.1.7; without
   this, `S + L` would be a second valid signature).
3. **`A` decodes strictly** as RFC 8032 Sec. 5.1.3 demands: the y-coordinate (the 255 low
   bits) is below `p = 2^255 − 19`, so non-canonical encodings are rejected; an x-coordinate
   exists, so the point is on the curve; and the encoding is not "x = 0 with sign bit 1".
4. **`A` is not of small order**: `[8]A` is not the neutral element. The 8 points of the
   torsion subgroup are refused as public keys.
5. **`R` decodes strictly** in the same way **and is not of small order**.
6. **The cofactorless equation `[S]B = R + [k]A` holds**, with
   `k = SHA-512(dom2 || R || A || PH(M)) mod L` (the bytes `R` and `A` as received). It is
   checked by encoding `[S]B − [k]A` and comparing the 32 bytes with `R`.

Where the rules come from, and what they mean:

- Rules 1, 2, 3 and 6 are RFC 8032. For the group equation the RFC gives the cofactored form
  `[8][S]B = [8]R + [8][k]A'` and adds that it is "sufficient, but not required, to instead
  check `[S]B = R + [k]A'`". This library checks the **cofactorless** form, as OpenSSL,
  BoringSSL, Go, libsodium and most other libraries do.
- Rules 4 and 5 are **stricter than RFC 8032**, which does not exclude small-order points.
  With a small-order `A` one signature verifies for many messages (for `A` = the neutral
  element, `R` = the neutral element and `S = 0` verify for every message); a key like that
  binds nothing. Rejecting it, together with rule 2, gives the property that a signature is
  bound to one message and one key (the "strongly binding" property of "Taming the many
  EdDSAs", https://eprint.iacr.org/2020/1244).
- **Consequence of the cofactorless equation:** every signature made by `nc_ed25519_sign`
  with an honestly generated key is accepted, and every signature accepted here is accepted
  by any verifier that implements RFC 8032 without further restrictions, cofactored or not.
  The other direction does not hold: a signature built with points of mixed order can satisfy
  the cofactored equation only, and is then **rejected here but accepted by a cofactored
  verifier** (the equation of FIPS 186-5, ZIP 215-style consensus rules). So do not mix this
  function with cofactored or batch verification where all parties must agree on validity.
  Batch verification is not offered for the same reason: it is inherently cofactored.
- **Comparison with other libraries** on the 12 vectors of ed25519-speccheck: the verdicts
  are those of libsodium (and of ed25519-dalek's `verify_strict`); OpenSSL, BoringSSL and Go
  additionally accept the vectors with a small-order `A` or `R` (and one with a non-canonical
  `A`). The crafted file `edge_oracle.txt` has 12 more inputs of that kind. Details:
  `tests/kat/ed25519/README.md`.
- Verification handles public data only and is **variable time** (early return on the first
  rule that fails, byte comparisons with `memcmp`).

## Implementation

| File | Content | Origin |
|---|---|---|
| `nc_ed25519.c` | Group law, scalar multiplication, arithmetic modulo L, encoding and decoding, EdDSA, API | written for libnewciphers (root `LICENSE`) |
| `../x25519/fiat/curve25519_64.c`, `curve25519_32.c` | GF(2^255 − 19): 5 limbs of 51 bits with `unsigned __int128` products, or 10 limbs of 25.5 bits with `uint64_t` products | fiat-crypto, unchanged; **the copy that `nc_x25519` vendors** |
| `fiat/LICENSE-MIT`, `LICENSE-APACHE`, `LICENSE-BSD-1`, `COPYRIGHT`, `AUTHORS`, `README.md` | licence files of that code, repeated here because `libnc_ed25519` contains it | fiat-crypto, unchanged |
| `tools/extract_rfc_vectors.py` | writes `tests/kat/ed25519/rfc8032.txt` from the RFC text | written for libnewciphers |
| `tools/gen_oracle_vectors.py` | writes the oracle-based vector files (libsodium, OpenSSL) | written for libnewciphers |

**Field arithmetic.** `nc_ed25519.c` includes one of the two fiat-crypto files that
`src/x25519/fiat/` holds (`#include "../x25519/fiat/…c"`): one copy of the machine-verified
code serves both libraries. Every function in those files is `static`, so each library gets
its own private instance and exports only its own `nc_<name>_*` symbols (checked with
`nm -g --defined-only`). fiat-crypto: https://github.com/mit-plv/fiat-crypto, commit
`88d4884b1206953d47654a6d91b0fab7849a4866`, licence "MIT OR Apache-2.0 OR BSD-1-Clause", used
under MIT; see `fiat/README.md` and `../x25519/fiat/README.md`. `src/ed25519` cannot be built
without the directory `src/x25519/fiat/` (CMake checks for it); it does not need the library
`nc_x25519`. The 64-bit file is used when the compiler defines `__SIZEOF_INT128__`, the
32-bit file otherwise; `-DNC_ED25519_FORCE_32` forces the 32-bit file. Both run the complete
test suite on every build: `test_ed25519` (library) and `test_ed25519_fe32`.
What the fiat-crypto proof covers is the field arithmetic. Everything in `nc_ed25519.c` is
ordinary hand-written code, covered by the tests below and not by a proof. With
`-Wsign-conversion` the generated files give two (64-bit) or three (32-bit) warnings in
`addcarryx`, `subborrowx` and `cmovznz`; they are left as they are because the files are kept
unchanged (the conversion in `cmovznz`, which `nc_ed25519.c` uses through
`fiat_25519_selectznz`, turns −1 into the all-ones mask, as intended).

**Group.** Points are in extended homogeneous coordinates `(X, Y, Z, T)`. Addition and
doubling are the formulas of RFC 8032 Sec. 5.1.4, which are complete on edwards25519: they
are valid for every pair of points, including equal points and the neutral element, so the
code has no special cases.

**Scalar multiplication** (`ge_scalarmult`, used for `[s]B`, `[r]B` and, in verification,
`[S]B` and `[k]A`): a table of `[0]P … [15]P` is built with 14 additions; then 64 windows of
4 bits from the top, each "4 doublings, 1 addition of the selected entry". There is no
precomputed base-point table and no signed recoding: the code is small and simple, not fast.

**Scalars modulo L** are 8 limbs of 32 bits. `sc_reduce512` reduces a 512-bit hash value:
the top 252 bits (a value below `2^252 < L`) are taken as they are, then for each of the 260
remaining bits `r = 2r + bit` followed by a masked subtraction of `L`. `sc_muladd` computes
`r + k·s` with an 8×8 schoolbook multiplication into 512 bits and reduces it the same way.

**SHA-512** comes from `nc_hash` (incremental interface; the message is hashed twice when
signing, once when verifying).

Speed (MinGW-w64 GCC 13.2 `-O3`, x86-64, one core, measured while the machine was busy with
other builds, so take it as an order of magnitude): public key about 0.1 ms, signature about
0.25 ms, verification about 0.25 ms; with the 32-bit field code about 0.2 / 0.4 / 0.4 ms.
Optimised libraries are roughly ten times faster.

Stack use: about 6 KB at the deepest point with either field code (GCC `-fstack-usage`: 3.6 KB
for a scalar multiplication with its table of 16 points, 1.6 KB for the verification function
above it, plus the SHA-512 context); no heap, no global state, no static tables.

## Constant time

Secret: the seed, `h = SHA-512(seed)` (scalar `s` and prefix), the nonce `r`, and every value
computed from them until it is part of the public key or the signature. Public: message,
context, their lengths, public key, signature.

- **Scalar multiplication:** fixed 64 windows, 4 doublings and 1 addition each, whatever the
  scalar. The table entry is selected by reading **all 16 entries** and keeping the wanted
  one under a mask (`ge_select`, through `fiat_25519_selectznz`, whose mask passes a value
  barrier); the window value is used nowhere else and is read with a public index. Complete
  formulas: no branch on a point, no special case for the neutral element (window value 0)
  or for doubling.
- **Scalars modulo L:** `sc_reduce512` runs the same 260 steps for every input; the choice
  between `r` and `r − L` is a mask that goes through an optimisation barrier
  (`ED25519_CT_OPAQUE`, an empty `asm` statement, the same device as in `src/x25519`).
  `sc_muladd` is a fixed schoolbook multiplication.
- **Encoding:** fixed inversion chain (254 squarings, 11 multiplications), branch-free
  `fiat_25519_to_bytes`; the sign bit is taken from the encoded x-coordinate.
- **SHA-512** (`nc_hash`): no secret-dependent branches or indices; the number of blocks
  depends on the public message length.
- **Wiping:** `h`, scalar, prefix, nonce, the point table, the accumulator and the working
  storage of the group operations are cleared with `nc_memzero()` before return.
- **No `NC_CT_DECLASSIFY`** is used in this scheme. The public key and the signature are
  secret-derived until they leave the function; nothing inside the library branches on them.
- **Assumption:** the 32×32→64 and 64×64→128 bit multiplication instructions run in constant
  time (true on current x86-64 and ARMv8-A processors, not on some small or old cores).
- **Verification is variable time** and must only be given public data.

Valgrind (`tests/ct/ct_check.c`, target `ed25519`: keypair, keypair_derand,
public_from_private, sign with an empty, a short and a 300-byte message, sign_ctx, sign_ph,
with the seeds marked secret; then verify on the public outputs) was run on 2026-12-19 with
Valgrind 3.20 on Linux, the whole library built with `-O2 -g` and `NC_CT_TESTING`, normal mode:
**0 contexts with GCC 12.5 and with clang 22.1.** Negative control (`ct_check
ed25519_negative_control`: the same valid signature marked secret again and given to the
variable-time `nc_ed25519_verify`): 11 contexts with GCC, 7 with clang, so the harness does see
secret-dependent branches in this code. Strict and audit modes were not run; with no marking in
the library they would build the same code. Details: `docs/CT_EVIDENCE.md`, section 7.

dudect (`tests/ct/dudect.c`, targets `ed25519_sign` and `ed25519_public_from_private`: one
fixed seed against random seeds): one run on Windows 11 with MinGW-w64 GCC 13.2 while the
machine was busy, 2,000 measurements per target: max |t| = 0.73 and 0.42 ("no evidence of
leak"; the threshold of the tool is 4.5). An indication, not a measurement.

The Rust port has the same structure but was not measured; the pure-Python port is not
constant-time (the native backend calls this C code).

## Tests

`tests/test_ed25519.c`, built twice (`test_ed25519`, `test_ed25519_fe32`); vector files and
their sources in `tests/kat/ed25519/README.md`. No expected value was produced by this
library.

| What | Source | Cases |
|---|---|---|
| Ed25519, Ed25519ctx, Ed25519ph known answers (public key, signature, verify; separation of the three schemes) | RFC 8032 Sec. 7.1, 7.2, 7.3, all vectors including the 1023-byte message and SHA(abc) | 5 + 4 + 1 |
| Verification, valid and invalid | Project Wycheproof `ed25519_test.json` (commit `cb2308fa`) | 210 (117 valid, 64 invalid, 29 acceptable: 21 accepted, 8 rejected) |
| Edge cases of the verification rules | ed25519-speccheck ("Taming the many EdDSAs"), verdicts of its libsodium row | 12 |
| More edge cases: small-order and mixed-order A and R, non-canonical encodings, non-points, S out of range | crafted inputs, verdicts from libsodium | 97 |
| Key pairs and signatures for message lengths 0 to 200 and up to 2000 bytes | computed by OpenSSL, compared with libsodium | 212 |
| The key pair of RFC 8410 Sec. 10 | values typed in from the RFC | 1 |
| API: NULL arguments, signature lengths 0 to 130, context rules, empty message, in-place signing, determinism, every bit of signature and public key flipped, RNG failure, one RNG call per key pair and none per signature | this test | |

## Limits and use

- One key can sign any number of messages; there is no per-key limit and no state.
- Ed25519 and Ed25519ctx read the message twice when signing, so the whole message must be in
  memory. Ed25519ph reads it once, but `nc_ed25519_sign_ph` and `nc_ed25519_verify_ph` also
  take the whole message in one buffer: there is no function that accepts a SHA-512 digest
  computed elsewhere, so a message that arrives as a stream cannot be signed without
  buffering it.
- Message and context lengths are not hidden by the timing.
- A public key is not validated when it is created or imported, only when a signature is
  verified (rules 3 and 4).

## What adding Ed25519 to the TLS integrations would take (not done)

- **OpenSSL provider** (`integrations/openssl-provider/`): OpenSSL has Ed25519 itself, so a
  provider implementation is only of interest for running libnewciphers' code, and it would
  compete with the default provider's "ED25519" (a property query would have to select it).
  It would need: a row for Ed25519 in the provider's algorithm table (`ncprov_algs.c`; the
  ML-DSA and SLH-DSA rows are the model) with the key management for a 32-byte private and
  public key; the signature operations (one-shot `digest_sign` / `digest_verify`, and the
  `context-string` / `instance` parameters if Ed25519ctx and Ed25519ph are wanted); the
  `CurvePrivateKey` form in the provider's PKCS#8 encoder and decoder (`ncprov_encdec.c`
  goes through `nc_keys`, which has the Ed25519 row now, but was written for the ML-KEM,
  ML-DSA and SLH-DSA key forms); and the TLS signature-algorithm capability `ed25519` (code
  point 0x0807, RFC 8446). OpenSSL's own verification accepts small-order points; this code
  does not, which would be a visible difference between the two providers. Not looked at in
  more depth than this.
- **rustls provider** (`integrations/rustls/`): a `SignatureVerificationAlgorithm` for
  `ED25519` (public key from SubjectPublicKeyInfo, `nc_ed25519::verify`) in the provider's
  `WebPkiSupportedAlgorithms`, and a `SigningKey` / `Signer` for `SignatureScheme::ED25519`
  that loads the PKCS#8 key with `nc_keys` and signs with `nc_ed25519::sign`. X.509 itself
  stays with rustls-webpki.
