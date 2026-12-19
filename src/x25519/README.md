# x25519 — X25519 (RFC 7748): Diffie-Hellman on Curve25519

Target `nc_x25519`, header `include/nc_x25519.h`. Standard: **RFC 7748, "Elliptic Curves for
Security", January 2016** (final RFC, nothing provisional), function X25519 only.

**X25519 is not post-quantum.** A quantum computer running Shor's algorithm recovers the
private key from the public key. X25519 is in this library only as the classical half of the
hybrid key exchanges (`nc_hybrid`: X-Wing and the TLS group X25519MLKEM768; `nc_hpke`: the
hybrid KEM MLKEM768-X25519), where a post-quantum KEM covers that risk and X25519 covers the
risk that the post-quantum scheme breaks, and as the group of DHKEM(X25519) of plain HPKE
(RFC 9180), kept for interoperability. No default of the library uses it alone. Do not use it
alone where post-quantum security is the goal.

**Not implemented:** signatures (the library has no Ed25519 and no other classical signature
scheme), X448 / Curve448, the NIST curves (P-256 and P-384 are in `nc_ecdh`), Edwards or
Weierstrass forms of Curve25519, point validation beyond what RFC 7748 prescribes, fixed-base
precomputation.

## API

Every buffer is exactly 32 bytes. Return value 0 (`NC_OK`) on success, non-zero (`NC_ERR`) on
failure. An output buffer may be the same pointer as an input buffer; partial overlap is not
supported. A NULL argument gives `NC_ERR`.

| Function | What it does |
|---|---|
| `nc_x25519_keypair(pk, sk)` | `sk` = 32 bytes from `nc_randombytes()`, **stored exactly as drawn** (unclamped, as RFC 7748 does); `pk = X25519(sk, 9)`. RNG failure: `NC_ERR`, `pk` and `sk` zeroed. `pk == sk` (same pointer) is refused. |
| `nc_x25519_public_from_private(pk, sk)` | `pk = X25519(sk, 9)` (base-point multiplication). |
| `nc_x25519_shared_secret(ss, sk, peer_pk)` | `ss = X25519(sk, peer_pk)` **with the all-zero check**: if the result is all zero, returns `NC_ERR` and `ss` holds 32 zero bytes. |
| `nc_x25519_shared_secret_raw(ss, sk, peer_pk)` | `ss = X25519(sk, peer_pk)` **without the check**: always `NC_OK`; a low-order `peer_pk` gives `ss` = 32 zero bytes. |
| `nc_x25519_scalarmult(out, scalar, u)` | The function `X25519(k, u)` of RFC 7748 Sec. 5. Identical computation to `_raw` (no check); RFC parameter names. |
| `nc_x25519_check_nonzero(ss)` | The check of RFC 7748 Sec. 6.1 alone: `NC_OK` if `ss` is not all zero, `NC_ERR` if it is. Constant time. |

Constants: `NC_X25519_PUBLICKEYBYTES`, `NC_X25519_SECRETKEYBYTES`, `NC_X25519_BYTES`,
`NC_X25519_SCALARBYTES` (32 each).

### The all-zero check: which function to call

X25519 returns the all-zero string when the peer's public value is a point of small order
(order 1, 2, 4 or 8, on the curve or its twist; with the non-canonical encodings and the
ignored top bit there are several byte strings for each). The shared secret is then
independent of the private key: a peer can force it. RFC 7748 Sec. 6.1: both sides "MAY check,
without leaking extra information about the value of K, whether K is the all-zero value and
abort if so".

- **`nc_x25519_shared_secret`** performs that check. Use it for plain ECDH and wherever the
  protocol demands the check. Read in this session: RFC 8446 (TLS 1.3) Sec. 7.4.2
  ("Implementations MUST check whether the computed Diffie-Hellman shared secret is the
  all-zero value and abort if so") and RFC 9180 (HPKE) Sec. 7.1.4 ("recipients MUST check
  whether the Diffie-Hellman shared secret is the all-zero value and abort if so").
- **`nc_x25519_shared_secret_raw`** / **`nc_x25519_scalarmult`** do not check and never
  fail for valid pointers. Use them only where a specification defines the shared secret as
  the bare X25519 output and handles (or deliberately does not need) the all-zero case
  itself, and for test vectors that include low-order points.
- **For the hybrid constructions** (`nc_hybrid`): the specifications of X-Wing and of
  X25519MLKEM768 decide this. They were not read for this part; `nc_hybrid` and `nc_hpke`
  were written later and made the choice from the texts, as their pages record: X-Wing (and
  the HPKE KEM MLKEM768-X25519) uses `_raw`, because the draft defines no rejection; the TLS
  group X25519MLKEM768 and the HPKE DHKEM use `_shared_secret`, the variant that rejects
  (`src/hybrid/README.md`, `src/hpke/README.md`).

How the check is implemented: the 32 output bytes are ORed together, the result is turned
into a bit without a branch, the output is ANDed with a mask derived from that bit, and the
return value is computed arithmetically from it. There is no branch on the result inside the
library; the caller learns exactly one thing, the verdict.

### Input handling (RFC 7748 Sec. 5)

- **Scalar:** clamped inside every scalar multiplication (`decodeScalar25519`: clear bits
  0, 1, 2 and 255, set bit 254) on a private copy. The stored private key is never modified,
  so keys that differ only in those five bits are different byte strings with the same effect.
- **u-coordinate:** bit 255 is ignored ("implementations of X25519 … MUST mask the most
  significant bit in the final byte"); the non-canonical values 2^255 − 19 … 2^255 − 1 are
  accepted and processed as if reduced modulo p ("Implementations MUST accept non-canonical
  values"). No input is rejected: points on the twist are processed like any other, as the
  design intends.
- **Output:** always the canonical encoding (fully reduced, bit 255 clear).

## Implementation

| File | Content | Origin |
|---|---|---|
| `nc_x25519.c` | Montgomery ladder (RFC 7748 Sec. 5), conditional swap, inversion chain, all-zero check, API | written for libnewciphers (root `LICENSE`) |
| `fiat/curve25519_64.c` | GF(2^255 − 19), 5 limbs of 51 bits, products in `unsigned __int128` | fiat-crypto, unchanged |
| `fiat/curve25519_32.c` | the same field with 10 limbs of 25.5 bits, products in `uint64_t` | fiat-crypto, unchanged |
| `fiat/LICENSE-MIT`, `LICENSE-APACHE`, `LICENSE-BSD-1`, `COPYRIGHT`, `AUTHORS` | upstream licence files | fiat-crypto, unchanged |
| `tools/gen_crosscheck.py` | generator of the self-generated cross-check file | written for libnewciphers |

**fiat-crypto** (https://github.com/mit-plv/fiat-crypto): field arithmetic generated from, and
proven correct against, a specification in the Coq proof assistant. Commit
`88d4884b1206953d47654a6d91b0fab7849a4866` (2026-12-18), files `fiat-c/src/curve25519_64.c`
and `fiat-c/src/curve25519_32.c`, taken byte for byte (SHA-256 in `fiat/README.md`). Licence
checked on that commit: `COPYRIGHT` says "MIT OR Apache-2.0 OR BSD-1-Clause … at your
option"; libnewciphers uses it under the MIT licence. What the proof covers is the field
arithmetic (the functions in those two files). The ladder, the inversion chain and the API
are ordinary hand-written code, covered by the tests below and not by a proof.

`nc_x25519.c` includes one of the two files (`#include "fiat/…c"`); every function in them is
`static`, so the library exports only `nc_x25519_*` symbols (checked with
`nm -g --defined-only`). The 64-bit file is used when the compiler defines
`__SIZEOF_INT128__` (GCC and clang on 64-bit targets), the 32-bit file otherwise;
`-DNC_X25519_FORCE_32` forces the 32-bit file. Both run the complete test suite on every
build: `test_x25519` (library) and `test_x25519_fe32` (same tests, 32-bit field code).

The ladder computes `z_2 = E * (BB + 121666 * E)` instead of the RFC's
`E * (AA + 121665 * E)`; the two are equal because `AA = BB + E`, and fiat-crypto provides
the multiplication by 121666. The inversion is `z^(p−2)` by the usual chain of 254 squarings
and 11 multiplications; for `z = 0` it gives 0, which yields the all-zero output RFC 7748
prescribes for low-order inputs.

Stack use: about 1.5 KB of field elements; no heap, no global state, no tables.

## Constant time

Secret: the private key / scalar, every intermediate value of the ladder, the shared secret.
Public: the peer's u-coordinate, the public key, and the verdict of the all-zero check.

- **Fixed work:** the ladder runs 255 steps for every scalar (bit 254 down to 0; no skipping
  of leading zeros, there are none after clamping).
- **Conditional swap:** `t = mask & (a ^ b); a ^= t; b ^= t` with `mask = 0 − bit`. The mask
  goes through an optimisation barrier (`X25519_CT_OPAQUE`, an empty `asm` statement, the
  same device as in `src/wgcm` and `src/accordion`, where clang turned such a mask into a
  branch). The scalar bit is used nowhere else; it is read with a public index.
- **Field arithmetic:** straight-line code (fiat-crypto), no branches, no tables. The final
  reduction and encoding (`fiat_25519_to_bytes`) subtract p under a mask.
- **Inversion:** fixed addition chain, independent of the value.
- **All-zero check:** see above; branch-free up to the return value.
- **Wiping:** the clamped scalar copy and all field elements are cleared with `nc_memzero()`
  before return.
- **No `NC_CT_DECLASSIFY`** is used in this scheme: nothing needs to be marked public inside
  the library.

Checked for this part: the assembly of `nc_x25519.c` from GCC 13.2 and clang 16.0.6
(x86-64, `-O2`, both field implementations) contains conditional jumps only for NULL checks,
the RNG result and loop counters, and no `cmov` or division.

Valgrind (`tests/ct/ct_check.c`, target `x25519`: keypair, public_from_private, shared_secret
accepted and rejected, shared_secret_raw, scalarmult, check_nonzero; private keys and shared
secrets marked secret) was run on 2026-12-19 with Valgrind 3.20 on Linux, the library built
with `-O2 -g` and `NC_CT_TESTING`, normal mode: 0 contexts with GCC 12.5 and with clang 22.1.
Strict and audit modes were not run. **Not run:** dudect (`tests/ct/dudect.c`, targets
`x25519_shared_secret` and `x25519_public_from_private`: fixed versus random private key).

A caller that branches on the return value of `nc_x25519_shared_secret` branches on a value
computed from the secret product. The verdict depends only on the peer's public value (a
low-order point gives zero for every clamped scalar), so a caller may mark it public with that
argument, as `nc_hpke` does; `nc_hybrid` handles it without a branch.

### Assumption: the multiply instruction is constant-time

The field code multiplies secret values. Constant time therefore depends on the CPU's
multiplier:

- **64-bit field code** (64 × 64 → 128 through `unsigned __int128`): compiles to `mul`/`mulx`
  on x86-64 and `mul` + `umulh` on AArch64. The assumption made here is that these run in
  data-independent time, as they do on current x86-64 and AArch64 processors (both vendors
  list their multiply instructions among those with data-independent timing: Intel under
  DOITM, Arm under DIT; those lists were not re-read for this part). The library does **not**
  set the DOITM or DIT control bits; an application that needs the architectural guarantee
  must enable them itself. On RISC-V the corresponding guarantee is the Zkt extension.
- **32-bit field code** (32 × 32 → 64): used where the compiler has no 128-bit type, which in
  practice means 32-bit targets. Some small cores have an early-terminating multiplier whose
  time depends on the operands (for example ARM Cortex-M3 `UMULL`, ARM7/ARM9 cores, some older
  PowerPC cores), and compilers for cores without a widening multiply call a library routine.
  On such a core this code is **not** constant-time; the library has no workaround.
- A compiler without the GNU `asm` extension gets no optimisation barrier (the macro is
  empty); MSVC is not supported by the library anyway.

## Test vectors (`tests/kat/x25519/`, see the README there)

| File | Source | Content |
|---|---|---|
| `rfc7748.txt` | RFC 7748, https://www.rfc-editor.org/rfc/rfc7748.txt, fetched 2026-12-19 | Sec. 5.2: both single vectors; iterated test after 1, 1,000 and 1,000,000 iterations. Sec. 6.1: Alice / Bob keys and shared secret |
| `wycheproof_x25519_test.json` | Project Wycheproof, https://github.com/C2SP/wycheproof, `testvectors_v1/x25519_test.json`, commit `cb2308fa39a7451e03405ef4796d62dc9924d82d`, unchanged | 518 cases: low-order points, non-canonical u, twist points, arithmetic edge cases |
| `crosscheck_selfgenerated.txt` | **self-generated, not standard vectors** | 924 inputs on which C, Rust and Python must agree |

## Tests (`tests/test_x25519.c`; both test programs run all of it)

- RFC 7748: every value above through `scalarmult`, `shared_secret`, `shared_secret_raw`,
  `public_from_private`; in-place over the scalar and over the u-coordinate. The
  1,000,000-iteration value runs only with `NC_FULL_KAT=1` (about a minute); 1 and 1,000
  iterations always run.
- Wycheproof: all 518 cases. `shared_secret_raw` and `scalarmult` must return the expected
  value in every case; `shared_secret` must return it for the 487 cases without the flag
  `ZeroSharedSecret` and must fail with a wiped output for the 31 cases with it;
  `check_nonzero` must agree. The test also checks that the flag is set exactly when the
  expected value is all zero, and the flag counts of the pinned file (31 low-order,
  19 non-canonical, 221 twist), so a scanner that skips cases or flags fails.
- Self-generated cross-check: 924 cases (32 with all-zero result).
- API: NULL arguments; key generation with a deterministic RNG (the private key equals the
  RNG output, unclamped); RNG failure (error returned, both buffers zeroed); 32 Diffie-Hellman
  round trips; modified private key / peer key give a different secret; the five clamped
  scalar bits and bit 255 of u do not change the result; u and u + p agree for u = 0 … 18;
  the low-order values 0, 1, p − 1, p, p + 1; every single-bit input of `check_nonzero`;
  in-place operation; system RNG.

## Limits

- Security level of curve25519 against classical attacks, RFC 7748 Sec. 7: "slightly under
  the standard 128-bit level"; against a quantum computer: none.
- The shared secret is not uniformly distributed key material: feed it to a KDF together
  with both public keys (RFC 7748 Sec. 6.1), as the hybrid constructions and HPKE do. This
  library does not do that inside `nc_x25519`.
- No contributory-behaviour guarantee from `_raw` / `scalarmult`; see the all-zero check.
- Private keys are 32 secret bytes in caller memory: the caller wipes them (`nc_memzero`).
