# newciphers.sqisign: SQIsign in pure Python

Port of `../../../src/sqisign` (SQIsign, NIST additional signatures round 3, upstream tag `nist-v3`,
portable `ref` build) to pure Python (standard library only, Python 3.11+).

## Security statement

Pure Python cannot be made constant-time (big integers, table lookups and the interpreter itself are
data-dependent). The Python port is for study, testing and interoperability, not for protecting secrets.

## What is ported

Everything the C header `include/nc_sqisign.h` exposes, for all three parameter sets:

| namespace | upstream variant | pk | sk | sig | keypair | sign | verify |
|---|---|---|---|---|---|---|---|
| `sqisign.lvl1` | SQIsign_p324_3  | 83  | 270 | 200 | yes | yes | yes |
| `sqisign.lvl3` | SQIsign_p500_27 | 129 | 417 | 306 | yes | yes | yes |
| `sqisign.lvl5` | SQIsign_p664_17 | 169 | 549 | 406 | yes | yes | yes |

```python
from newciphers.sqisign import lvl1
pk, sk = lvl1.keypair()
sig = lvl1.sign(b"message", sk)          # detached, lvl1.BYTES bytes
assert lvl1.verify(sig, b"message", pk)  # -> bool; a wrong-length signature is False, a wrong-length key raises NcError
```

Constants: `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `BYTES`. Randomness comes from
`newciphers.common.randombytes` (48 bytes per key generation and per signature, expanded with
SHAKE-256 into the domain-separated streams of the C code), so with the same random bytes the port
produces the same keys and signatures as the C library.

## Layout

```
__init__.py        public API (lvl1, lvl3, lvl5)
_loader.py         imports impl/ once per level (like the C build compiles the sources per variant)
gen_precomp.py     converts the C tables (precomp/ref/<variant>/*.c, *.h) into precomp/lvl{1,3,5}.py
precomp/           GENERATED constants (rerun: python -m newciphers.sqisign.gen_precomp)
impl/params.py     constants of the bound level
impl/fp2.py        GF(p), GF(p^2)                          (C: gf)
impl/ec.py         Montgomery x-only arithmetic, bases, 2^n-isogenies, pairings/dlogs   (C: ec)
impl/hd.py         (2,2)-isogeny chains in the theta model (C: hd)
impl/verify.py     encodings, hash-to-challenge, verification (C: verification)
impl/ibz.py        big integers with the C bit-length bound, primality, xgcd, ...        (C: mp)
impl/prng.py       SHAKE-256 PRNG with domains             (C: common/generic/prng.c)
impl/lll.py        fixed-iteration lattice reduction       (C: quaternion/.../lll)
impl/quat_base.py, impl/quaternion.py   algebra, ideals, norm equations (Qlapoty), sampling (C: quaternion)
impl/id2iso.py     ideal <-> isogeny glue                  (C: id2iso)
impl/sign.py       secret keys, key generation, signing    (C: signature)
```

Python integers replace the C limb arithmetic, but the C `ibz_t` carries a bit-length bound that is
propagated by every operation and decides how many PRNG bytes each sampling consumes; `Ibz` tracks
that bound exactly. All algorithms that consume randomness or make choices (sampling, primality
tests, lattice reduction, norm-equation search, square-root choices, basis canonicalisation, hints,
encodings) follow the C code step for step.

## Test status

`python -m unittest tests.test_sqisign` (from `src_python`), all passing:

- KAT (`../tests/kat/sqisign/*.rsp`, complete copies of the three upstream files, 100 vectors per level, the
  same files the C test uses): with the NIST CTR_DRBG seeded as in the C test, `keypair()` and `sign()`
  reproduce **pk, sk and signature bit for bit**. Default run: the first 3 / 2 / 1 vectors of lvl1 / lvl3 /
  lvl5 through `keypair()` + `sign()` and the first 5 stored signatures per level through `verify()`;
  `NC_FULL_KAT=1` runs all 100 vectors of every level (about an hour).
- Rejection of modified messages, signatures (every field), public keys, hint bytes, non-canonical field
  encodings, singular curve coefficients and degenerate inputs; a signature of the wrong length is not valid (`False`), a key of the wrong length raises `NcError`.
- Signing with malformed, corrupted or inconsistent secret keys raises `NcError`; a failing randomness source
  raises `NcError`.
- The PRNG state is per thread; two threads signing concurrently produce two valid, different signatures.
- Round trips with system randomness (fresh key pair; signing with a KAT key incl. the empty message).

During development every layer was additionally compared against the compiled C library on random
inputs (big integers: value and bound; lattice reduction; all quaternion functions incl. PRNG stream
position; traced intermediate values of key generation and signing).

## Robustness (same fixes as in the C library, see `../../../src/sqisign/README.md`, "Robustness")

- `sign()` validates the secret key (`secret_key_from_bytes_checked`: canonical public key, prime odd ideal
  norm below p, 0 <= x, y < n, (2x)^2 + (2y+1)^2 + p = 0 mod 4n, odd matrix determinant) and verifies the
  signature it produced before returning it. Arithmetic exceptions of the internal layers on malformed input
  are reported as `NcError` (`keypair`, `sign`) or as `False` (`verify`).
- `verify()` decodes strictly: a public key or signature with a field coordinate >= p is rejected (the
  upstream decoder replaces such a coordinate by 0).
- Key generation makes at most 64 attempts; a failed Qlapoty step is reported instead of raised/aborted; the
  square-root samplers of the big-integer layer are bounded (256 draws).
- The PRNG root seed and default stream are thread-local (`threading.local`). They used to be module
  globals: two threads signing at the same time then shared one root seed, i.e. the same commitment
  randomness for two different challenges, which reveals the secret key.
- Python integers are unbounded, so the capacity checks of the C/Rust big-integer layer (fault flag) have no
  counterpart here: where C would overflow and fail closed, Python computes the exact value.

## Speed (CPython 3.14, loaded development machine)

| | keypair | sign | verify |
|---|---|---|---|
| lvl1 | 0.6 s | 1.6 s | 0.3 s |
| lvl3 | 0.7-1.8 s | 2-4 s | 0.8 s |
| lvl5 | 1.1-3 s | 3.5-9.5 s | 1.6 s |

Whole test file (default run, 37 tests): 6 to 7 minutes measured on the heavily loaded development machine (single operations ran 3 to 5 times slower than the timings above during those runs); most of it is in the key generation and signing vectors and in the malformed-key tests, which sign once or twice per level.

## Deviations from the C code

- Not constant-time (see above); no secret wiping.
- (No longer a deviation:) if the gluing step of a (2,2)-isogeny chain fails (only possible for invalid
  signatures), upstream's C code continues with uninitialised stack contents because its helper returns 0
  both for failure and for a valid position. The Python port always rejected immediately; the C library and
  the Rust port now do the same.
- Code inside `#ifndef NDEBUG` (assertions, order checks) is not ported: the library is built with
  `NDEBUG`.
- Behaviour for inputs outside a function's documented domain (C undefined behaviour) is not reproduced.
