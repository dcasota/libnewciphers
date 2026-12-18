# SQIsign in libnewciphers

Isogeny-based signature scheme (smallest public key + signature of the NIST additional-signature
candidates). Advanced to round 3 of NIST's Additional PQC Signatures (NIST IR 8610).

## Upstream

- Repository: https://github.com/SQISign/the-sqisign (project page: https://sqisign.org)
- Version: tag **`nist-v3`**, commit `6d017708db403bf83977fa70770fc4f7f9e9ff21`
  ("third-round version of SQIsign", 2026-09-01) — the **round-3 "tweaked"** submission.
- Implementation: portable reference build (`SQISIGN_BUILD_TYPE=ref`, `SQISIGN_GF_IMPL_REF`), 64-bit radix
  with `__uint128_t` (falls back to radix 32 if unavailable). No GMP: since round 2, SQIsign ships its own
  bounded big-integer layer (`src/mp`), so key generation and signing need no external library.
- License: Apache-2.0 (`LICENSE`, `NOTICE` copied from upstream). Some files carry additional notices:
  `fips202.c` (public domain + Apache-2.0), `common/ref/aes_c.c` (MIT + Apache-2.0, test only),
  `common/ref/randombytes_ctrdrbg.c` (NIST notice + Apache-2.0, test only).

## Parameter sets

| API name | upstream variant | NIST level | pk  | sk  | sig |
|----------|------------------|-----------|-----|-----|-----|
| `lvl1`   | SQIsign_p324_3   | I         | 83  | 270 | 200 |
| `lvl3`   | SQIsign_p500_27  | III       | 129 | 417 | 306 |
| `lvl5`   | SQIsign_p664_17  | V         | 169 | 549 | 406 |

Public header: `include/nc_sqisign.h` (`nc_sqisign_<ps>_keypair/sign/verify`, detached fixed-length signatures).

## What was changed

- Only the sources needed for the `ref` build were copied into `upstream/` (same tree layout as the
  repository; tests, benchmarks, apps, scripts, the broadwell/arm64 assembly and upstream CMake files omitted).
  `upstream/src/quaternion/ref/lvlx/test/random_input_generation.c` is kept because upstream links it into
  the quaternion library.
- Upstream's CMake is replaced by `CMakeLists.txt` here, which mirrors upstream's `ref` source lists and
  compiles each parameter set as its own OBJECT library merged into the single static `nc_sqisign`.
- `upstream/include/sqisign_namespace.h` (patched, marked `libnewciphers:`): symbol prefix `sqisign_` ->
  `nc_sqisign_`, and `SQISIGN_API` no longer expands to `__declspec(dllexport)` on Windows. Builds define
  `SQISIGN_NAMESPACE_GENERIC_AS_VARIANT`, so every upstream symbol becomes `nc_sqisign_<variant>_ref_*`.
- `nc_sqisign_namespace.h` (force-included) namespaces the symbols upstream's header does not cover
  (Keccak/SHA-3/SHAKE in `fips202.c`, timing helpers in `tools.c`, `randombytes*`).
- `upstream/src/common/generic/randombytes_system.c` was removed and replaced by `nc_sqisign_rng.c`, which
  draws from `nc_randombytes()`.
- `nc_sqisign_api.c` provides the libnewciphers API on top of `sqisign_keypair/sign_signature/verify`
  (with static asserts that the header sizes match upstream's `encoded_sizes.h`).
- Secret wiping: `sqisign_secure_clear/free` (`common/generic/mem.c`) call `nc_memzero()`, and `sqisign.c` wipes the
  expanded `secret_key_t` after key generation and signing.
- Constant-time hardening (output-preserving, KATs unchanged) - see "Constant-time" below. Every change in the
  upstream tree is marked with a `libnewciphers:` comment.

## Tests / KAT status

`tests/test_sqisign.c`: round-trips (3x lvl1, 1x lvl3, 1x lvl5) with tampered message / signature /
length rejection and empty messages, then KAT. The KAT installs upstream's NIST AES-256 CTR_DRBG
(`common/ref/randombytes_ctrdrbg.c` + `aes_c.c`, renamed to `nc_sqisign_kat_*`, test binary only) via
`nc_randombytes_set_hook()` and reproduces **exactly** pk, sk and signature (sm = sig || msg) of the first
3 vectors (count 0-2) of upstream `KAT/PQCsignKAT_{270_SQIsign_p324_3,417_SQIsign_p500_27,549_SQIsign_p664_17}.rsp`
for all three levels; trimmed copies live in `tests/kat/sqisign/`. ctest runs the test inside that directory
(Windows `fopen` cannot open the non-ASCII absolute path); the KAT files are opened by their fixed basenames
relative to the working directory (no path is taken from the command line), and every length parsed from a `.rsp`
file is range-checked before use.

## Constant-time

Upstream states that the big-integer (`mp`), quaternion and id2iso layers are not constant-time; only `gf`, `ec`
and `hd` are designed (and checked upstream) to be. A fully constant-time SQIsign signer is open research. This
section records what the ctgrind check finds in this port, what was fixed here without changing any output (all
KATs are bit-identical), and what remains.

**Method.** Valgrind memcheck "ctgrind" (same set-up as `tests/ct/ct_check.c`, target `sqisign_lvl1`): every
RNG byte and the secret key are poisoned; pk, signature and the return codes are declassified. Each reported
context is a secret-dependent branch (`Conditional jump`) or address (`Use of uninitialised value`). Upstream's
own declassifications (`include/ct_testing.h`, `CT_TESTING_MAKE_PUBLIC`) are now enabled in ct builds (see below).
Contexts are attributed to the first frame in a SQIsign source file (libc `mem*` / `__udivmodti4` frames to their
caller), split into key generation and signing. Verification reports nothing (all inputs are public).

| Layer | keygen before -> after | sign before -> after | Status |
|---|---|---|---|
| GF(p), GF(p^2) (`gf`) | 0 -> 0 | 0 -> 0 | constant-time (modarith-generated) |
| elliptic curves, 2D isogenies (`ec`, `hd`) | 26 -> 0 | 24 -> 0 | constant-time; remaining reports were upstream's public-by-design bits, now declassified |
| id2iso / signature glue | 46 -> 1 | 37 -> 5 | secret-length `memcpy` in `ibz_to_digit_array` fixed |
| big integers `ibz` (`mp.c`) | 5172 -> 4006 | 9249 -> 7713 | not constant-time (see residual) |
| Montgomery mod-q (`modqx.c`) | 1072 -> 1259 | 543 -> 629 | arithmetic is CT; reports come from secret-dependent operand sizes |
| primality (BPSW, `primality_test.h`) | 274 -> 303 | 150 -> 150 | modexp + residue compare now CT; sieve / Lucas / Jacobi are not |
| quaternion leaf code | 8 -> 41 | 17 -> 44 | branches on secret flags/values in ideal/lattice code |
| SHAKE squeeze length (`fips202.c`) | 30 -> 30 | 2 -> 2 | `ibz_rand_interval` squeezes `bitlen(b)+64` bits; `b`'s bound is secret-dependent |
| **total** | **6628 -> 5640** | **10023 -> 8543** | errors: 6.34M -> 10.0M |

Total contexts: **16651 -> 14183** (one run, lvl1, x86-64 `-O2 -g`; counts depend on the random path and are
indicative). Before = this port at nist-v3 as imported. The *error* count (dynamic occurrences) rises because
the constant-time replacements (fixed-window exponentiation, doubling chain for the Montgomery one) execute a
fixed number of steps whose loop bounds are still the secret-dependent operand sizes (cause 1 below); with
sizes declassified the `modqx` layer reports **0** contexts. The small increases in `modqx`/primality/quaternion
contexts have the same origin, or are branches that moved from the old early-exit comparisons in `mp.c` into
their quaternion callers, which now receive a constant-time result and branch on it.

### Where the leakage comes from

1. **Secret-dependent operand sizes (most contexts).** `ibz_t` is fixed-capacity, but carries a `bitlen` bound
   that every loop uses (`NUM_LIMBS(bitlen)` limbs, `numwords` of the mod-q layer, the PRNG byte count of
   `ibz_rand_interval`). The variable-time algorithms set that bound from the data: Lehmer `ibz_gcd/xgcd/invmod`
   (trimmed lengths, `bitlen = ibz_bitsize(cofactor)+1`), `ibz_sqrt_floor` (`ceil(bitsize/2)`),
   `ibz_probab_prime` (tight copy), `quat_lattice_bound_parallelogram` (`ibz_bitsize+1`). From there the size
   taint spreads to otherwise constant-time code (`ibz_add/mul/cneg`, all of `modqx`). A diagnostic build that
   declassifies every `bitlen` assignment reports 4702 contexts instead of 14183 and **zero** in `modqx`, i.e.
   roughly two thirds of the remaining contexts leak "only" operand lengths (~log2 of secret intermediate values).
   This cannot be removed without changing outputs: the bound determines how many PRNG bytes
   `ibz_rand_interval` consumes, so making bounds public changes the random stream and therefore the KATs.
2. **Value-dependent algorithms.** Knuth division (`ibz_div/ibz_mod`), Lehmer GCD/XGCD/inverse,
   Jacobi/Legendre symbols, Cornacchia, Tonelli-Shanks iteration counts, the Lucas part of BPSW, HNF and the
   lattice enumeration/rejection loops in `ideal.c`/`qlapoty.c`/`lattice.c`. Constant-time big integers alone do
   not fix these: they need constant-time algorithms (safegcd-style divsteps, fixed-iteration division, CT HNF).
3. **Primality of secret primes.** Keygen and commitment search for an equivalent ideal of prime norm; the
   accepted prime is secret and runs through BPSW. The exponentiations and residue comparisons are now
   constant-time; sieving, Jacobi and Lucas steps are not.

### What actually handles secrets

* **Keygen:** everything after the random ideal draw is secret: the random ideal of public prime norm (its
  generator is secret), the shorter equivalent ideal of secret prime norm (rejection + BPSW), the
  ideal-to-isogeny translation (Qlapoty: XGCD, square roots, Cornacchia, lattice reduction) and the resulting
  isogeny evaluation (`ec`/`hd`, constant-time). The public key and the basis hints are public by design.
* **Signing:** the commitment ideal and isogeny (ephemeral secret; leaking it together with the signature
  reveals the secret isogeny), the response element/ideal computed from the **secret key ideal** and the
  challenge ideal (`quat_response_element`, `quat_ideal_intersect_O0`, `quat_random_ideal_O0_given_arbitrary_odd_norm`)
  and `dim2id2iso_ideal_to_isogeny_qlapoty` on `ideal_skchall_aux`. These are the operations whose leakage
  matters; the hash-to-challenge, verification and the final basis/hint encoding work on public data.
* Rejection-sampling flags (whether a fresh random candidate is rejected) are public: rejected candidates are
  discarded, so the iteration count is independent of the accepted value.

### Fixes in this port (all output-preserving, marked `libnewciphers:`)

* ct builds define `ENABLE_CT_TESTING`, activating upstream's `CT_TESTING_MAKE_PUBLIC` annotations in `ec`/`hd`
  (basis-hint search trajectory, curve `A == 0`, validity bits that never fail for honest inputs, keygen
  success flag). Added the same for the commitment success flags (`sign.c`) and the rejection flags of
  `quat_random_ideal_O0_given_prime_norm` and `quat_ideal_small_equivalent_coprime_enumeration` (`ideal.c`).
* `mp.c`: branch-free `ibz_cmp`, `mp_compare`, `ibz_is_zero`, `ibz_is_one`, `ibz_bitsize` (via the existing
  `ibz_bitsize_ct`), `mp_clz_digit`, `mp_shl_words/mp_shr_words`; dead secret-dependent scan removed from
  `normalise()`; new fixed-length `ibz_to_digits_n` behind `ibz_to_digit_array` (was a `memcpy` of
  `NUM_LIMBS(bitsize)` limbs) and in the secret-key encoder and `fp2_dlog_2e`.
* Modular exponentiation in the mp layer (`modxpowe_non_ct`, used by BPSW, `ibz_sqrt_m1_mod`, Tonelli-Shanks,
  `p = 3 mod 4` square roots) now uses upstream's fixed-window `modqx_modxpowe_windowed` (masked table scan);
  `modqx_modone` always uses the constant-time doubling chain (upstream's `modone_div` Knuth division removed);
  `probprime_mont_equal_internal` compares and reduces with masks. CMake option `NC_SQISIGN_VT_MODEXP=ON`
  restores the variable-time exponentiation (the speed difference was within run-to-run noise on the dev machine).
* Signing: inverses / reductions modulo the public `2^(RESPONSE_BITS+HD_EXTRA_TORSION)` (and
  `2^TORSION_EVEN_POWER` in `dim2id2iso`) use the fixed-step Newton-Hensel `ibz_invmod_2e` and `ibz_mod2exp`
  instead of Lehmer `ibz_invmod` / Knuth `ibz_mod`.
* Masked conditional negation in `quat_random_ideal_O0_given_prime_norm`; non-short-circuit `ibz_vec_2_is_zero`.

### Residual leakage and exploitability

What remains is leakage of (a) the sizes of secret intermediate integers and (b) control flow of variable-time
number-theoretic algorithms (division, GCD/XGCD, Jacobi, Cornacchia, Lucas, HNF, lattice enumeration) on values
derived from the secret key ideal and the per-signature commitment. A co-located attacker with fine-grained
observation (cache / branch-predictor / SGX-style single-stepping) should be assumed to learn much of this
trace; variable-time GCD and modular inversion are classic sources of practical key recovery in other schemes.
For a remote network attacker the signal is weak: one signature runs many thousands of variable-time big-integer
operations on fresh per-signature randomness, total signing time varies by tens of percent for reasons unrelated
to the key, and no end-to-end timing attack on SQIsign's quaternion layer is known to us (Dec 2026). Treat this
implementation as **not side-channel hardened**: fine for verification anywhere (verification is clean), and for
signing on machines where the attacker cannot run code or measure precise timings.

### Recommended path

1. Fixed-precision integers with public bounds - the line of ePrint 2025/1649 (Kim, Lee, Kim, Lee; PKC 2026,
   first SQIsign with fixed-precision arithmetic), 2026/1031 (smaller fixed sizes) and 2026/2049 (tighter
   bounds for the quaternion algorithms). This removes cause 1 but changes PRNG consumption, so it must come
   with new KATs (upstream).
2. Constant-time algorithms on top: Bernstein-Yang safegcd divsteps for `ibz_gcd/xgcd/invmod` (fixed
   iteration count from the public bound), fixed-iteration division, constant-time HNF, ideal-generator and
   GeneralizedRepresentInteger / Qlapoti (ePrint 2025/2192, Basso, He et al.), constant-time dimension-4
   lattice reduction (ePrint 2025/027; upstream already ships the CT `lll` package), CT big-integer layer
   (Kouider, Mukherjee, Jacquemin, Kutas, LNCS 15651; Timecop/Valgrind-checked).
3. Until then, upstream `main` (checked Dec 2026) has no newer constant-time work beyond nist-v3: its ctgrind
   recipe deliberately suppresses `mp`, quaternion and id2iso (`test/ct-quaternion.supp`). A CT bignum or a
   safegcd drop-in alone was assessed here and not adopted: with secret-dependent bounds the safegcd would have
   to run at the full 1920-bit capacity (~5,500 divsteps per call) and would still sit between leaking
   neighbours, for little gain.

Reproduce: `bash tools/ct/ct_build.sh /tmp/nc-sqisign && bash tools/ct/ct_run.sh /tmp/nc-sqisign sqisign_lvl1`
(WSL/Linux, Valgrind).

## Caveats

- Signing is slow (roughly 0.3-0.6 s lvl1, 1.5 s lvl3, 2-3 s lvl5 on the dev machine with this portable build;
  upstream's broadwell/arm64 field arithmetic is not included).
- Key generation and signing are **not constant-time** in the big-integer / quaternion / id2iso layers (see
  "Constant-time"); verification is.
- The PRNG state is thread-local (`_Thread_local`; emulated TLS on MinGW, which yields `__emutls_v.nc_sqisign_*`
  and `.refptr.nc_sqisign_*` compiler-generated symbols — all carry the `nc_sqisign_` prefix).
