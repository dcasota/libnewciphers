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
  `nc_sqisign_`, and `SQISIGN_API` expands to nothing (upstream: `__declspec(dllexport)` on Windows, default visibility elsewhere,
  which would put upstream's API into the export table of a Mach-O shared library). Builds define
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
- Fail-closed behaviour and input validation (output-preserving for valid inputs, all 300 upstream KAT vectors
  unchanged) - see "Robustness" below.

## Robustness (changes relative to upstream)

Upstream's reference code guards its internal preconditions with `assert()`. The library is built with `NDEBUG`,
so in upstream's release build a violated precondition is not detected. The following was found by reading the
code paths behind the public API and by feeding it malformed inputs, and is fixed here (same fixes in the Python
and Rust ports):

| Defect in upstream's release build | Fix |
|---|---|
| `dim2id2iso.c` called `abort()` (after `fprintf(stderr, ...)`) when Qlapoty fails; five more `fprintf(stderr)` diagnostics in `qlapoty.c`, `stdorder.c`, `sign.c` | no process abort and no output from library code: the failure is returned (key generation retries, signing returns an error) |
| `protocols_sign` only `assert`ed the result of the commitment and of the ideal-to-isogeny step and continued with unset curves on failure | both are checked; signing fails |
| `protocols_keygen` retried forever (`while (!found)`), and `sqisign_keypair` encoded and returned the key structures even when key generation had failed | at most 64 attempts (honest runs need one); on failure both outputs are zeroed and an error is returned |
| `secret_key_from_bytes` validates nothing. Signing with a corrupted secret key crashed (division by zero, `abort()`), hung (`ibz_legendre` loops forever when gcd(a, p) != 1) or returned success with a signature that does not verify | `secret_key_from_bytes_checked`: canonical public key and valid curve; ideal norm n odd, (BPSW) prime, n < p; 0 <= x, y < n; (2x)^2 + (2y+1)^2 + p = 0 mod 4n; odd matrix determinant. In addition `sqisign_sign_signature` verifies every signature against the public key stored in the secret key before returning it (about 10% of the signing time; verification handles public data only) |
| `gluing_start_chain` (`hd/gluing.c`) returns 0 both when the gluing isogeny fails and for the valid strategy position 0; `theta_chain_compute_impl` cannot tell them apart and continues on uninitialised stack data (`first_step`, `thetaQ1`, `thetaQ2`, `pts`). Reachable from verification with a malformed signature | failure returns `GLUING_START_CHAIN_FAILED` (-2) and the chain is rejected at once |
| `public_key_from_bytes` / `signature_from_bytes` ignore the canonicity flag of `fp2_decode`: a coordinate >= p is silently replaced by 0 | `sqisign_verify` / `sqisign_open` decode strictly and reject non-canonical encodings |
| The big-integer layer (`mp.c`, fixed capacity `IBZ_NLIMBS` limbs) clamps every bound to the capacity and only `assert`s that results fit, divisors are non-zero, moduli fit the Montgomery layer and sampling ranges are valid: in a release build a violation wraps silently, divides by zero, writes past a buffer (`ibz_copy_bits`, `ibz_rand_interval`) or loops forever (`ibz_sqrt_m1_mod`, Tonelli-Shanks non-residue search, `ibz_legendre`) | every such precondition is checked in release builds; a violation sets a sticky per-thread fault flag (`ibz_fault_*`, see `mp.h`) and returns a defined value; the unbounded loops are bounded (256 draws); `ibz_legendre` returns 0 when gcd(a, p) != 1. `sqisign_keypair` and `sqisign_sign_signature` fail if the flag is set |

**Side channels of the new checks.** The secret-key validation runs big-integer code on the secret ideal at
every signature (comparisons, one division, BPSW on the norm: constant-time modular exponentiation, but
variable-time sieve / Lucas / division). This is the same class of leakage as the rest of signing (see
"Constant-time"); it adds no new kind of secret-dependent operation. The verification of the produced signature
handles public data only (the encoded signature and the public key; both are declassified for ct builds, as is
the validation result). The ctgrind counts in "Constant-time" were measured before these checks were added and
have not been re-measured.

**Capacity of the big integers.** `ibz_t` holds 1920 / 2560 / 3520 bits (lvl1 / lvl3 / lvl5; upstream's
`IBZ_NLIMBS` = 30 / 40 / 55). Upstream proves the bounds of the lattice-reduction code with `_Static_assert`s
(`lll_config.h`); the bounds of the remaining quaternion code are not proven anywhere, only exercised.
Measured with an instrumented build over the default test run (round trips, malformed inputs, 100 / 50 / 30
KAT vectors): the largest value ever produced by `ibz_add/sub/mul` had 1166 / 1780 / 2363 bits (61% / 70% /
67% of the capacity), but the tracked `bitlen` *bound* reached 1827 / 2799 / 3711 bits, i.e. at lvl3 and lvl5
it exceeds the capacity and is clamped (352 and 148 times in that run). At those levels "bound <= capacity"
therefore proves nothing; correctness rests on the actual values staying about 30% below the capacity.
Here the capacity is *checked at run time* instead (fault flag above: whenever a bound is clamped, the actual
operands / result are tested), and the result is additionally covered by the sign-then-verify step, so an
overflow cannot produce a wrong signature silently. The overflow test of `ibz_mul`
and `ibz_mul_2exp` is conservative by one bit (it may report a product that would just have fitted); in all 300
KAT vectors and all test runs the flag was never set.

**Verification strictness.** The specification's canonicity check of the response matrix accepts entries below
2^(RESPONSE_BITS + 2) and normalises only the first non-zero entry. The top two bits of an entry add a point of
order <= 4 to a basis point, which the kernel of the response isogeny does not see. Consequently a valid signature
can have a small number of other valid encodings (3 to 4 single-bit variants were found per signature in tests,
all in those bit positions). This is the behaviour of the specification and of upstream and is kept; SQIsign
claims EUF-CMA, not strong unforgeability. Every other single-bit modification of a signature or public key
(all byte positions are tested), every other value of the three hint bytes, non-canonical field encodings and
singular curve coefficients are rejected.

**Remaining rejection loops.** The samplers in the quaternion layer (`quat_random_ideal_O0_given_prime_norm`,
`quat_ideal_small_equivalent_coprime_enumeration`,
`quat_lattice_sample_from_ball`, Qlapoty) retry until success without an iteration bound, as upstream. Each
iteration draws fresh PRNG output and succeeds with constant probability for inputs in the function's domain;
the secret-key validation keeps signing inside that domain.

**Stack and global state.** No heap allocation. Peak stack use of keypair + sign + verify measured on x86-64
(MinGW gcc 13, `-O2`): below 96 KiB (lvl1), 192 KiB (lvl3), 256 KiB (lvl5). The only mutable global state is the
PRNG root / default domain and the fault flag, all `_Thread_local`; there are no lazily initialised tables.
The dimension-2 lattice reductions (`lehmer_xgcd.c`, `gaussian_xgcd.c`) run a fixed number of outer iterations
that upstream describes as "heuristic but wide"; a failure there would surface as a signing error through the
sign-then-verify step.

**Primality.** `ibz_probab_prime(n, reps)` is BPSW (sieve, Miller-Rabin base 2, strong Lucas-Selfridge)
followed by `reps - 24` Miller-Rabin rounds with random bases from the SHAKE-256 PRNG (`QUAT_primality_num_iter`
= 64 / 96 / 128, i.e. 40 / 72 / 104 random rounds).

## Tests / KAT status

`tests/test_sqisign.c`: round-trips (3x lvl1, 1x lvl3, 1x lvl5) with tampered message / signature /
length rejection and empty messages; malformed inputs (per level: one flipped bit in every byte of a signature
and of a public key, all values of the hint bytes, constant fillings, non-canonical coordinates, singular curve
coefficients, wrong lengths; signing with all-zero / all-one / single-byte-corrupted secret keys; a failing
randomness source); then KAT. The KAT installs upstream's NIST AES-256 CTR_DRBG
(`common/ref/randombytes_ctrdrbg.c` + `aes_c.c`, renamed to `nc_sqisign_kat_*`, test binary only) via
`nc_randombytes_set_hook()` and reproduces **exactly** pk, sk and signature (sm = sig || msg) of upstream
`KAT/PQCsignKAT_{270_SQIsign_p324_3,417_SQIsign_p500_27,549_SQIsign_p664_17}.rsp`: the first 100 / 50 / 30
vectors of lvl1 / lvl3 / lvl5 in the default run (about 2 minutes in total), all 100 per level with
`NC_FULL_KAT=1` (all 300 pass). `tests/kat/sqisign/` holds complete copies of the three upstream files (LF line
endings, 0.8-0.9 MB each). ctest runs the test inside that directory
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

- Signing is slow (roughly 0.2 s lvl1, 0.5 s lvl3, 0.9 s lvl5 on the dev machine with this portable build,
  including the verification of the produced signature; key generation 0.06 / 0.15 / 0.2 s, verification
  17 / 65 / 115 ms; upstream's broadwell/arm64 field arithmetic is not included).
- Only the pure, randomised signature of the submission is provided (no context string, no pre-hash mode and no
  deterministic or derive-from-seed variant: the specification defines none). A key pair is derived from 48
  random bytes; there is no API to import that seed.
- The expanded commitment / response values on the stack of the signer are not wiped (upstream wipes only the
  secret-key structure and the PRNG state; so does this port).
- Key generation and signing are **not constant-time** in the big-integer / quaternion / id2iso layers (see
  "Constant-time"); verification is.
- The PRNG state is thread-local (`_Thread_local`; emulated TLS on MinGW, which yields `__emutls_v.nc_sqisign_*`
  and `.refptr.nc_sqisign_*` compiler-generated symbols — all carry the `nc_sqisign_` prefix).
