# ecdh — Elliptic-curve Diffie-Hellman on NIST P-256 and P-384

Target `nc_ecdh`, header `include/nc_ecdh.h`.

What it is: the **ECC CDH primitive** of **NIST SP 800-56A Rev. 3** (April 2018) Sec. 5.7.1.2
with cofactor h = 1, on the curves P-256 (secp256r1) and P-384 (secp384r1)
of FIPS 186-4 D.1.2 / SP 800-186, with the encodings of **TLS 1.3, RFC 8446** Sec. 4.2.8.2
(public value) and 7.4.2 (shared secret). All of these are final documents; nothing here is
provisional.

**ECDH on these curves is not post-quantum.** A quantum computer running Shor's algorithm
recovers the private key from the public key. The two curves are in this library only because
post-quantum constructions of the library need them: they are the classical halves of the
hybrid TLS 1.3 key exchanges SecP256r1MLKEM768 and SecP384r1MLKEM1024 (built in `nc_hybrid`,
not here) and of the HPKE hybrid KEMs MLKEM768-P256 and MLKEM1024-P384 (`nc_hpke`), where
ML-KEM covers the quantum risk and the curve covers the risk that ML-KEM breaks; and they are
the groups of DHKEM(P-256) and DHKEM(P-384) of plain HPKE (RFC 9180), kept for
interoperability. No default of the library uses a curve alone. P-384 is the curve the NSA document on CNSA 2.0 names for compliant
devices before the transition; CNSA 2.0 itself contains no elliptic curve (see the root
README, section "Which cipher for which job"). **P-521 is not implemented:** no post-quantum
hybrid of the library uses it.

**Not implemented:** ECDSA and any other signature (so no arithmetic modulo the group order n
beyond the range check of a private key), compressed and hybrid point encodings (first byte
0x02, 0x03, 0x06, 0x07 are rejected), ASN.1 / SubjectPublicKeyInfo encodings (see `nc_keys`),
any other curve (P-521, P-224, secp256k1, Brainpool, ...), the cofactor/"MQV"/"unified model" schemes
of SP 800-56A (only the primitive), a key-derivation step, fixed-base precomputation, scalar
blinding.

## API

Per curve `<c>` = `p256`, `p384`. Return value 0 (`NC_OK`) on success, non-zero
(`NC_ERR`) on failure. On every failure the output buffers are filled with zero bytes. A NULL
argument gives `NC_ERR`. Output buffers may overlap input buffers in any way (outputs are
written last).

| Function | What it does |
|---|---|
| `nc_ecdh_<c>_keypair(pk, sk)` | Private scalar d uniform in [1, n-1] by rejection sampling, `pk = d * G`. `NC_ERR` if `nc_randombytes()` fails or returns 64 rejected candidates in a row. |
| `nc_ecdh_<c>_public_from_private(pk, sk)` | `pk = d * G`. `NC_ERR` if `sk` is not in [1, n-1]. |
| `nc_ecdh_<c>_shared_secret(ss, sk, peer_pk)` | Validates `peer_pk` fully, then `ss` = x-coordinate of `d * Q`. `NC_ERR` if `peer_pk` is invalid or `sk` is not in [1, n-1]. |
| `nc_ecdh_<c>_validate_public(pk)` | Full public-key validation; `NC_OK` if valid. |

| | P-256 | P-384 |
|---|---|---|
| `NC_ECDH_<C>_PUBLICKEYBYTES` (0x04 ‖ X ‖ Y, SEC 1 uncompressed) | 65 | 97 |
| `NC_ECDH_<C>_SECRETKEYBYTES` (scalar d, big-endian) | 32 | 48 |
| `NC_ECDH_<C>_BYTES` (shared secret: x-coordinate, big-endian, leading zeros kept) | 32 | 48 |

The buffers have exactly these lengths; **the caller checks the length of a key share received
from a peer** before calling (in TLS a key share of another length is a decode error).

The shared secret is the raw x-coordinate, as SP 800-56A and RFC 8446 Sec. 7.4.2 define it
("leading zeros found in this octet string MUST NOT be truncated"). It is not uniformly
distributed and must go through a KDF (the TLS key schedule, HKDF, the hybrid combiner).

### Key generation

FIPS 186-5 Appendix A.2.2 (with the conversion A.4.2, "discard method") and SP 800-56A Rev. 3
Sec. 5.6.1.2.2 ("key pair generation by testing candidates"), both read for this part: obtain
a string of len(n) random bits, read it as the integer c, reject it if c > n − 2, otherwise
d = c + 1. `keypair` draws `SECRETKEYBYTES` bytes from `nc_randombytes()` (the bit
length of n is a multiple of 8 on both curves, so no bit is surplus). FIPS 186-5 A.2.2 returns an error for a rejected candidate and
leaves the repetition to the caller; SP 800-56A repeats ("go to step 4"). `keypair` repeats, up
to 64 candidates. A candidate is rejected with probability below 2^-32 (P-256) and 2^-190 (P-384),
so 64 rejections in a row mean a broken generator (for example one that
returns only 0xff bytes) and are reported as an error.

The strength of the key is the strength of `nc_randombytes()` (or of the RNG installed with
`nc_randombytes_set_hook()`); the library adds nothing to it.

### Public-key validation

`shared_secret` and `validate_public` perform the **full** validation of SP 800-56A Rev. 3
Sec. 5.6.2.3.3, which contains the three steps RFC 8446 Sec. 4.2.8.2 demands:

1. Q is not the point at infinity: the input has the form 0x04 ‖ X ‖ Y, which cannot encode
   it (SEC 1 encodes infinity as the single byte 0x00), and a pair (X, Y) that satisfies the
   curve equation is a finite point (the pair (0, 0) is not on either curve).
2. X and Y are in [0, p − 1] (non-reduced coordinates are rejected, not reduced).
3. Y² = X³ − 3X + b (mod p).
4. n·Q = O: **not computed**, because it holds for every point that passed step 3. The group
   order of each curve is the prime n (cofactor h = 1), so every finite point has order n.
   RFC 8446 says the same: "For these curves, implementors do not need to verify membership
   in the correct subgroup."

Skipping step 3 would allow the invalid-curve attack (the peer sends a point of small order
on another curve y² = x³ − 3x + b′; the result reveals d modulo that order). The validation
happens before the private key is used, in every call; there is no "unchecked" variant.
Validation works on public data and is **not** constant-time (early returns, `memcmp`).

A private key outside [1, n−1] is rejected by `public_from_private` and `shared_secret`.

## Implementation

| File | Content | Origin |
|---|---|---|
| `ecdh_curve.inc` | group law, scalar multiplication, inversion, validation, key generation, API (template, included once per curve) | written for libnewciphers (root `LICENSE`) |
| `ecdh_fe_mont.inc` | thin field layer over the fiat-crypto functions (byte order, Montgomery domain) | written for libnewciphers |
| `nc_ecdh_p256.c`, `nc_ecdh_p384.c` | domain parameters; include the fiat file and the template | written for libnewciphers |
| `ecdh_internal.h` | choice of the limb size, optimisation barrier, retry bound | written for libnewciphers |
| `fiat/p256_64.c`, `p384_64.c`, and the `_32.c` variants | field arithmetic | fiat-crypto, unchanged |
| `LICENSE-MIT`, `LICENSE-APACHE`, `LICENSE-BSD-1` (also in `fiat/` with `COPYRIGHT`, `AUTHORS`) | upstream licence files of fiat-crypto; they apply to `fiat/` only | fiat-crypto, unchanged |
| `tools/convert_vectors.py`, `tools/gen_own_invalid.py` | build the files of `tests/kat/ecdh/` | written for libnewciphers |

**fiat-crypto** (https://github.com/mit-plv/fiat-crypto): field arithmetic generated from, and
proven correct against, a specification in the Coq proof assistant. Commit
`88d4884b1206953d47654a6d91b0fab7849a4866` (2026-12-18), files `fiat-c/src/p{256,384}_{64,32}.c`,
taken byte for byte (SHA-256 in `fiat/README.md`). Licence checked on that commit: `COPYRIGHT`
says "MIT OR Apache-2.0 OR BSD-1-Clause … at your option"; libnewciphers uses it under the MIT
licence. The proof covers the field arithmetic only. The group law, the scalar multiplication,
the validation and the API are ordinary hand-written code, covered by the tests below and not
by a proof.

Each curve file includes one fiat file; every function in it is `static`, so the library
exports only the eight `nc_ecdh_*` functions (checked with `nm -g --defined-only`). The 64-bit
field code is used when the compiler defines `__SIZEOF_INT128__` (GCC and clang on 64-bit
targets), the 32-bit code otherwise (MSVC, 32-bit targets); `-DNC_ECDH_FORCE_32` forces the
32-bit code. Both run the complete test suite on every build: `test_ecdh` (library) and
`test_ecdh_fe32` (same tests, 32-bit field code).

**Group law.** Homogeneous projective coordinates (X : Y : Z), infinity = (0 : 1 : 0), with the
complete formulas of J. Renes, C. Costello, L. Batina, "Complete addition formulas for prime
order elliptic curves", EUROCRYPT 2016 (ePrint 2015/1060): Algorithm 4 (addition, a = −3) and
Algorithm 6 (doubling, a = −3), written step by step with the step numbers of the paper. The
formulas were written from the algorithms of the paper as the author of this part knows them
(the paper was not fetched in this session); they are checked in `src_python/tests/test_ecdh.py`
against textbook affine arithmetic for all pairs out of infinity, G, 2G, −G, −2G and random
points, with random projective scaling (P + P, P + (−P), P + O, O + O included), and by all
vectors below.

**Scalar multiplication.** Fixed 4-bit windows from the most significant end: the windows are
the hex digits of the big-endian scalar (64 / 96 of them), so there is no recoding. Per
window: four doublings, one table selection, one addition. The table holds 0·P … 15·P and is
built for every call (14 point operations), for the base point too. Then one inversion
(Z^(p−2), square-and-multiply over the public exponent) and the conversion to bytes.

**Speed** is modest: this is simple, uniform code, not a tuned implementation. Measured on the
(shared, loaded) development machine, x86-64, one `shared_secret`: P-256 about 0.4 ms (clang 16
-O3) to 0.7 ms (GCC 13 -O3), P-384 1.3 – 2.3 ms; the 32-bit field code is
about 1.5 – 2 times slower. `public_from_private` costs the same.

Stack use (GCC 13 `-O3 -fstack-usage`, largest frame plus the frames below it): roughly 4 KB
(P-256) and 5 KB (P-384), about the same for both limb sizes; no heap, no global
state, no static tables.

## Constant time

Secret: the private scalar (and every key-generation candidate), every point computed from it,
the shared secret. Public: the peer's public key and the verdict of its validation, the own
public key, the domain parameters.

- **Fixed work:** every scalar multiplication runs the same 2·`SECRETKEYBYTES` windows with the
  same sequence of field operations, whatever the scalar (leading zero windows included).
- **No exceptional cases:** the complete formulas are valid for every pair of points, so
  doubling-by-addition, P + (−P) and the point at infinity (the accumulator during leading zero
  windows, the table entry 0 for a zero window) need no branch and no special handling.
- **Table selection:** all 16 entries are read; the wanted one is kept with a mask
  (`mask = 0 − (index == j)`, computed arithmetically). The mask goes through an optimisation
  barrier (`NC_ECDH_CT_OPAQUE`, an empty `asm` statement, the device of `src/wgcm` and
  `src/accordion`, where clang turned such a mask into a branch). No secret-indexed load.
- **Field arithmetic:** straight-line fiat-crypto code, no branches, no tables; the final
  reduction and encoding (`to_bytes`) are branch-free.
- **Inversion:** Z^(p−2) with the public exponent: the operation sequence is fixed.
- **Range checks** of scalars and candidates: byte-wise borrow chain, no early exit.
- **Wiping:** the scalar copy, the table, the accumulator, the temporaries of every point
  operation and the coordinate buffers are cleared with `nc_memzero()`. Not cleared: the local
  variables inside the fiat-crypto functions (generated code, kept unchanged), which may leave
  limbs of intermediate products on the stack.
- **MSVC:** the barrier is empty there (no inline `asm`); the code is the same, but nothing
  stops that compiler from recognising the mask. Not examined.

### Declassifications (`NC_CT_DECLASSIFY`, all in `ecdh_curve.inc`)

Four values at six marking lines (`valid` and `finite` are each marked in two functions),
compiled once per curve (12 in the object code). They are listed with their line numbers in
`docs/CT_DECLASSIFICATIONS.md`:

| Site | Value | Why it is public |
|---|---|---|
| `keypair`: `accept` | 1 bit: "candidate c ≤ n − 2" | The comparison is constant-time; only its result is revealed. A rejected candidate is discarded and wiped and never becomes (part of) a key, so the bit describes a value that is not used. For the accepted candidate the bit is 1, which says c ≤ n − 2, true for every private key by definition of the key space. Candidates are independent draws, so the number of rejections carries no information about the accepted one. This is the rejection flag FIPS 186-5 A.4.2 / SP 800-56A 5.6.1.2.2 make visible anyway (retry or error). Rejection probability: < 2^-32 (P-256), < 2^-190 (P-384). |
| `public_from_private`, `shared_secret`: `valid` | 1 bit: "private key in [1, n − 1]" | Constant-time comparison. The bit is 1 for every key `keypair` produces, so for all legitimate keys it is a constant. A 0 reveals only that the caller passed a value that is not a private key (0 or ≥ n); the function stops and returns the error, which the caller sees in any case. |
| `ec_base_mult`, `shared_secret`: `finite` | 1 bit: "result is not the point at infinity" | For d in [1, n − 1] and a point of prime order n (G, or a peer key that passed full validation) d·Q is never the point at infinity, so the bit is the constant 1 on every reachable path. It implements the error exit of SP 800-56A 5.7.1.2 step 2 and guards against a fault or a bug. |
| `ec_base_mult`: `out` | the public key 0x04 ‖ X ‖ Y | It is the public output of `keypair` / `public_from_private`. |

### Evidence and what is missing

- `tests/ct/ct_check.c`, targets `ecdh_p256`, `ecdh_p384` (Valgrind): keypair with
  a first candidate of all 0xff (secret, rejected) and an accepted one, public_from_private,
  shared_secret on both sides, shared_secret with an invalid peer key, both functions with the
  secret scalar 0. Private keys (RNG output) and shared secrets are marked secret; public keys
  and return values are marked public by the harness. Run on 2026-12-19 under Valgrind 3.20 on
  Linux (library built with `-O2 -g` and `NC_CT_TESTING`, normal mode): 0 contexts in each
  target (the run was made when the library still had a third curve, P-521, with a third
  target, since removed), with GCC 12.5 and with clang 22.1. Strict and audit modes were not run.
- `tests/ct/dudect.c`, targets `ecdh_<c>_shared_secret` and `ecdh_<c>_public_from_private`
  (fixed versus random private key, fixed valid peer key). Run for this part on Windows
  x86-64 (GCC 13.2, the targets extracted into a separate program, level "thorough":
  5,000 / 2,000 measurements per target for P-256 / P-384): max |t| between 0.87
  and 1.75 over that run, which also held the two targets of the since removed P-521, "no
  evidence of leak" for all of them. This is a small number of measurements on a
  loaded machine: an indication, not a proof; a longer run on a quiet machine is still to do.
- Assembly (GCC 13.2 and clang 16.0.6, x86-64, `-O2`, both limb sizes, both curves): no
  division instruction and no `cmov`; `ec_table_select` was read (GCC `-O3`, P-384): its only
  conditional jumps are the two loop counters and a comparison of the two buffer addresses. The
  remaining conditional jumps (about 50 per file: loops, NULL checks, validation, verdicts)
  were **not** classified one by one.
- The Rust port has not been checked with either tool.

### Assumption: the multiply instruction is constant-time

The field code multiplies secret values, so constant time depends on the CPU's multiplier.

- **x86-64** (64-bit field code, 64×64→128-bit products through `unsigned __int128`, compiled
  to `MUL`/`MULX`/`IMUL`): assumed to run in time independent of the operands. Intel documents
  these instructions as having data-operand-independent timing (on processors with the DOITM
  mode: when that mode is enabled, which this library does not do itself); for AMD no such list
  was consulted. Stated from memory of the vendor documentation, not re-read for this part, and
  not measured beyond the dudect run above.
- **arm64** (`MUL` + `UMULH`): both are in the set covered by Arm's DIT (data-independent timing)
  feature; on cores with DIT the guarantee holds when the DIT bit is set, which this library does
  not do itself (the operating system or the application has to). Without DIT the common 64-bit
  cores are believed to have constant-time multipliers, but that is not guaranteed by the
  architecture. Not tested here (no arm64 machine).
- **32-bit field code** (32×32→64-bit products): constant-time on x86 and on ARM cores with a
  full multiplier; some small cores (Cortex-M0/M3 class, old ARM7/ARM9) have early-terminating
  multipliers and would leak. On a 32-bit target without a 64-bit multiply instruction the
  compiler may call a runtime helper, whose timing was not examined.
- The compiler must not turn `unsigned __int128` multiplication into a library call with
  data-dependent branches. In the x86-64 assembly examined (GCC 13.2, clang 16.0.6) there is no
  call to `__multi3` or any other arithmetic helper. arm64 output was not examined.

## Tests

`tests/test_ecdh.c` (CTest names `ecdh` and `ecdh_fe32`), vectors in `tests/kat/ecdh/` (sources,
versions and hashes in the README there):

- NIST CAVP ECC CDH primitive: 25 vectors per curve (own public key and shared secret).
- NIST CAVP KeyPair: 10 per curve, through `public_from_private` and through `keypair` with a
  scripted RNG (candidate d − 1).
- NIST CAVP PKV (public-key validation): 12 per curve.
- RFC 5903 Section 8: one exchange per curve, both sides.
- Project Wycheproof `ecdh_secp{256,384}r1_ecpoint_test`: 1,145 tests; every "invalid" and
  "acceptable" (compressed) key must be rejected with the output zeroed.
- Own tests, labelled as such: 164 self-made keys (`own_public_keys.txt`: points on curves with
  another b, twist points, unreduced coordinates, range cases); every single-bit change of the
  encoding of G; nine other first bytes; private keys 0, n, n + 1, all-ones; d = n − 1;
  overlapping buffers; NULL arguments; outputs zeroed on failure; rejection sampling at the
  boundaries (c = 0, n − 2, n − 1, n, 2^bits − 1); RNG failure at the first
  and at a later call; an RNG that only returns rejected candidates.

No small-stack run was made (stack use is a few KB, see above).
