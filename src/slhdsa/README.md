# SLH-DSA (FIPS 205) — libnewciphers integration

- **Standard:** FIPS 205 *Stateless Hash-Based Digital Signature Standard* (final, August 2024).
  This is **not** round-3 SPHINCS+ (which is incompatible: different domain separation / message encoding).
- **Upstream:** https://github.com/pq-code-package/slhdsa-c (M.-J. Saarinen; derived from SLotH)
- **Version:** `main` at commit `4d41884ab277ad7511fdc54123744a565b79b9a1` (2026-12-06,
  "Zeroize sensitive intermediate values"). The repository has no release tags. On 2026-12-22
  this commit was still the head of `main`.
- **To re-check at the next import** (from the review of OpenSSL's commits of 2024-12-20 to
  2026-12-18, item L1): OpenSSL's own SLH-DSA got more wiping of secret temporaries
  (`ce3acbd07e`, `8780b5bcff`, `7970e288ee`), two fixes of its heap handling (`066bfdc946`,
  `dd59758d07`), an exact length for the key-generation seed (`6e770d38c7`) and a speed-up
  that keeps the hash state of the public seed (`9f01bfa158`). The review found nothing to
  change here: the pinned commit is the one that adds the wiping, the code allocates nothing on
  the heap, and the API takes fixed lengths. Not determined: whether slhdsa-c keeps that hash
  state as well (performance only). A new commit has to be checked for the wiping before it is
  imported.
- **License:** Apache-2.0 OR ISC OR MIT (`LICENSE`, copied verbatim from upstream).

## Parameter sets (all 12)

| Set                | Cat | pk (B) | sk (B) | sig (B) | API prefix               |
|--------------------|-----|--------|--------|---------|--------------------------|
| SLH-DSA-SHA2-128s  | 1   | 32     | 64     | 7856    | `nc_slhdsa_sha2_128s_`   |
| SLH-DSA-SHA2-128f  | 1   | 32     | 64     | 17088   | `nc_slhdsa_sha2_128f_`   |
| SLH-DSA-SHA2-192s  | 3   | 48     | 96     | 16224   | `nc_slhdsa_sha2_192s_`   |
| SLH-DSA-SHA2-192f  | 3   | 48     | 96     | 35664   | `nc_slhdsa_sha2_192f_`   |
| SLH-DSA-SHA2-256s  | 5   | 64     | 128    | 29792   | `nc_slhdsa_sha2_256s_`   |
| SLH-DSA-SHA2-256f  | 5   | 64     | 128    | 49856   | `nc_slhdsa_sha2_256f_`   |
| SLH-DSA-SHAKE-128s | 1   | 32     | 64     | 7856    | `nc_slhdsa_shake_128s_`  |
| SLH-DSA-SHAKE-128f | 1   | 32     | 64     | 17088   | `nc_slhdsa_shake_128f_`  |
| SLH-DSA-SHAKE-192s | 3   | 48     | 96     | 16224   | `nc_slhdsa_shake_192s_`  |
| SLH-DSA-SHAKE-192f | 3   | 48     | 96     | 35664   | `nc_slhdsa_shake_192f_`  |
| SLH-DSA-SHAKE-256s | 5   | 64     | 128    | 29792   | `nc_slhdsa_shake_256s_`  |
| SLH-DSA-SHAKE-256f | 5   | 64     | 128    | 49856   | `nc_slhdsa_shake_256f_`  |

## API (include/nc_slhdsa.h)

Per set: `keypair`, `sign`/`verify` (pure SLH-DSA, empty context, hedged), `sign_ctx` /
`sign_ctx_deterministic` / `verify_ctx` (context string ≤ 255 bytes), `hash_sign` /
`hash_sign_deterministic` / `hash_verify` (HashSLH-DSA with 12 pre-hash functions, `nc_slhdsa_prehash`),
and for ACVP testing `keypair_internal` (Alg. 18, from SK.seed/SK.prf/PK.seed), `sign_internal`
(Alg. 19, explicit addrnd or NULL = deterministic), `verify_internal` (Alg. 20).
Hedged signing draws `opt_rand` (n bytes) from `nc_randombytes()`; deterministic signing uses
`opt_rand = PK.seed`. RNG failure is returned as an error (keygen zeroes sk and pk, sign zeroes the
signature). Signatures are fixed-length; verify rejects any other length.
`keypair_internal` is also the way to regenerate a key pair from stored seeds (3n bytes from an
approved RBG). FIPS 205 defines no key-format check beyond the lengths (pk = 2n, sk = 4n bytes),
which the fixed-size API implies; there is consequently no `check_sk` function.

### Minimum strength of the pre-hash (HashSLH-DSA)

FIPS 205 section 10.2 (page 38): "To maintain the same level of security strength when the
content is hashed at the application level or when using the pre-hash version of SLH-DSA, the
digest that is signed needs to be generated using an **approved** hash function or XOF (e.g., from
FIPS 180-4 [8] or FIPS 202 [6]) that provides at least 8n bits of classical security strength
against both collision and second preimage attacks [6, Table 4]." Footnote 18: "Obtaining at
least 8n bits of classical security strength against collision attacks requires that the digest
to be signed is at least 2n bytes in length." Section 10.2.2: "SHA-256 and SHAKE128 are only
appropriate for use with SLH-DSA parameter sets that are claimed to be in security category 1."
The text is a requirement on the digest ("needs to be"), not a "shall" on the implementation;
nothing in FIPS 205 requires a weaker pre-hash to be accepted, and a pqc-forum question of
2026-01-28 whether it binds implementations has no NIST answer (as of 2026-12-30).

`hash_sign`, `hash_sign_deterministic` and `hash_verify` refuse (`NC_ERR`, like any other bad
argument) a pre-hash whose collision strength (FIPS 202 Table 4) is below 8n bits; for the 12
functions the second-preimage strength of Table 4 is never lower, so collision strength decides,
and the rule equals "digest at least 2n bytes". On signing the refusal comes before the RNG is
asked, and the signature buffer is zeroed.

| pre-hash | collision strength | 128s / 128f (n = 16) | 192s / 192f (n = 24) | 256s / 256f (n = 32) |
|---|---|---|---|---|
| SHA2-224, SHA2-512/224, SHA3-224 | 112 bits | refused | refused | refused |
| SHA2-256, SHA2-512/256, SHA3-256, SHAKE128 (256-bit output) | 128 bits | accepted | refused | refused |
| SHA2-384, SHA3-384 | 192 bits | accepted | accepted | refused |
| SHA2-512, SHA3-512, SHAKE256 (512-bit output) | 256 bits | accepted | accepted | accepted |

- **Verification refuses as well (fail-closed).** FIPS 205 Alg. 25 has no such check, but the
  verifier is where the weak digest does harm: a collision in a 112-bit (or, on a category 3 / 5
  key, 128-bit) digest is a forgery under a key meant to be stronger. A verifier that accepted
  such signatures would keep the attack open even though this library never makes them.
- The three 224-bit ids stay in `nc_slhdsa_prehash` (source and ABI compatibility) but are
  refused on every set. The same rule is in the Rust port (`Err(NcError::InvalidInput)` /
  `false`) and the Python port (`NcError` from signing and verification, both backends).
- ACVP: the `SLH-DSA-sigGen/sigVer-FIPS205` sample vectors also pair sets with weaker pre-hash
  functions (for example SHA2-224 with SLH-DSA-SHA2-192s). The 23 such vectors in
  `tests/kat/slhdsa` are expected refusals (see Tests); an ACVP harness for a weaker combination
  can still build M' itself and use `sign_internal` / `verify_internal`.

## What was vendored / changed

- Vendored (`upstream/`): `sha2_256.c sha2_512.c sha2_api.h sha3_api.c sha3_api.h sha3_f1600.c
  slh_dsa.c slh_dsa.h slh_prehash.c slh_prehash.h slh_sha2.c slh_shake.c slh_adrs.h slh_param.h
  slh_var.h slh_sys.h plat_local.h cbmc.h`. Not vendored: tests, ACVP client, proofs, nix, Makefiles.
- Upstream is parameter-struct based (`const slh_param_t *`), so the sources are compiled once; the
  wrapper `nc_slhdsa_api.c` generates the per-set functions and checks at run time that the sizes in
  the public header match upstream (`slh_pk_sz/slh_sk_sz/slh_sig_sz`).
- `nc_slhdsa_namespace.h` (force-included) renames every upstream global — including upstream's own
  portable SHA-256/SHA-512 and SHA-3/Keccak — to `nc_slhdsa_*`, and maps `slh_zeroize` to
  `nc_memzero` (built with upstream's `SLH_CONFIG_CUSTOM_ZEROIZE`). `nm` shows only `nc_slhdsa_*`.
- Edits to upstream code (each marked `libnewciphers:` in the source; there are no others):
  1. `upstream/slh_sys.h` routes `SLH_CT_TESTING_SECRET/DECLASSIFY` to
     `NC_CT_SECRET/NC_CT_DECLASSIFY` (include/nc_ct.h) when `NC_CT_TESTING` is defined.
  2. `upstream/sha2_256.c` (2026-12-22, hardware SHA-256, see below): it includes
     `src/hash/nc_hash_internal.h`; upstream's `sha2_256_compress()` is renamed to
     `static void sha2_256_compress_portable()`, its body unchanged; a new
     `sha2_256_compress()` after it (the function upstream's other files call, so `slh_sha2.c`,
     `slh_prehash.c` and the incremental functions are untouched) asks
     `nc_hash_internal_sha256_hw_compress()` and falls back to the portable code. Nothing else
     in the file changed. To re-apply at the next import: the three marked places in
     `sha2_256.c`, nothing in any other upstream file.
- `nc_slhdsa` links `nc_hash` (for that one private entry point; `-DNC_ONLY=slhdsa` pulls it in).
  No public symbol is added: `nc_hash_internal_*` is not in `src/common/nc_exports.txt` and not
  exported from the shared library.
- MinGW: `-mcmodel=small` (avoids global `.refptr.*` stubs).

## Hardware SHA-256 compression (SHA2 sets)

Every SHA-256 computation of slhdsa-c goes through one function, `sha2_256_compress()`
(`upstream/sha2_256.c`): F and PRF of all six SHA2 sets, and H, T_l, H_msg and PRF_msg of the two
category-1 sets (FIPS 205, section 11.2; categories 3 and 5 use SHA-512 for these four), the
WOTS+ chains (which call the compression directly on a prepared state) included, and the
SHA-256 pre-hash of HashSLH-DSA on the 128 sets (SHA-224 is refused as a pre-hash, see above). That function now uses the hardware compression of `nc_hash` where `nc_hash`
selects it:

| Architecture | Instructions (`src/hash/README.md`) | `NC_CPU_DISABLE` to switch it off |
|---|---|---|
| x86-64 | SHA-NI with SSSE3 and SSE4.1 | `sha_ni` (or `sha_ni,sha2`) |
| AArch64 | ARMv8 SHA-256 (FEAT_SHA256) | `sha2` (or `sha_ni,sha2`) |

- **The same code as `nc_hash`.** No intrinsic is duplicated: slhdsa-c calls
  `nc_hash_internal_sha256_hw_compress()` (`src/hash/nc_hash_internal.h`), which runs
  `sha256_hw_blocks`, the function the ctest `hash_hw_disasm` audits, under the same test
  (`nc_cpu_has()`), and returns 0 where there is no hardware compression; then upstream's
  portable code runs.
- **Chosen at every compression.** The state format of slhdsa-c (the chaining value as eight
  big-endian words, then the block) is turned into native words in place, compressed and
  turned back; no copy of the state is made. Both implementations give the same result for every
  state, so the selection may change between two compressions without effect on the result (the
  differential test does that). `nc_cpu_has()` is two atomic loads after its first call.
- **Switching it off:** `NC_CPU_DISABLE=sha_ni,sha2` at run time, `-DNC_HASH_HWACCEL=OFF` at
  build time (then `nc_hash` has no hardware compression and slhdsa-c's portable code always
  runs).
- **Unchanged:** slhdsa-c's SHA-512 (H, T_l, H_msg and PRF_msg of the 192 and 256 sets stay
  portable, so these sets gain less), the SHAKE sets (Keccak), the Rust port and the
  pure-Python backend (the Python native backend calls this library and uses it).

### Performance

Measured by `test_slhdsa bench` (ctest `slhdsa_bench`) in two release dry runs of 2026-12-22,
[51093572674](https://github.com/dcasota/libnewciphers/actions/runs/51093572674) (commit
`474405e`, this change on `main` `06da4da`) and
[51107119165](https://github.com/dcasota/libnewciphers/actions/runs/51107119165) (commit
`10a9483`, the same code on `main` `92137a1`), on the GitHub runner of each platform, binaries
of the release compiler (zig 0.17.1). The runners of the two runs were partly other machines. Method: wall-clock time per call, median of 15 calls (5 for signing and 7 for key
generation of the `s` sets); `sign` is pure, hedged SLH-DSA of a 32-byte message; both
compressions in the same process, the portable one selected with the test mask. The runners ran
two tests at a time, so single values are noisy (the Apple M1 runner most of all). Processor as
the program read it.

Milliseconds, hardware / portable (speed-up), the two category-1 sets, run 51093572674:

| Platform (runner) | Processor | 128s sign | 128s verify | 128f sign | 128f verify |
|---|---|---|---|---|---|
| linux-x86_64 (`ubuntu-24.04`) | AMD EPYC 9V74 | 130.265 / 431.931 (3.32x) | 0.127 / 0.440 (3.46x) | 6.230 / 20.746 (3.33x) | 0.384 / 1.267 (3.30x) |
| windows-x86_64 (`windows-2022`) | AMD EPYC 9V74 | 136.397 / 459.048 (3.37x) | 0.139 / 0.442 (3.18x) | 6.402 / 20.896 (3.26x) | 0.390 / 1.251 (3.21x) |
| macos-x86_64 (`macos-15-intel`) | Intel Core i7-8700B, **no SHA-NI** | - / 1669.905 | - / 0.792 | - / 43.278 | - / 2.660 |
| linux-arm64 (`ubuntu-24.04-arm`) | Arm, CPU part 0xd49 (Neoverse-N2) | 118.281 / 392.099 (3.31x) | 0.118 / 0.407 (3.46x) | 5.654 / 18.804 (3.33x) | 0.335 / 1.172 (3.50x) |
| windows-arm64 (`windows-11-arm`) | ARMv8 Family 8 Model D49 | 144.433 / 432.131 (2.99x) | 0.160 / 0.454 (2.84x) | 6.970 / 20.851 (2.99x) | 0.426 / 1.254 (2.95x) |
| macos-arm64 (`macos-15`) | Apple M1 (Virtual) | 140.145 / 679.133 (4.85x) | 0.198 / 0.586 (2.96x) | 6.829 / 29.704 (4.35x) | 0.479 / 1.524 (3.18x) |

Speed-up of the other sets, run 51093572674 (their H, T_l, H_msg and PRF_msg use SHA-512, which
stays portable):

| Platform (speed-up) | 192s sign | 192s verify | 192f sign | 192f verify | 256s sign | 256s verify | 256f sign | 256f verify | keygen 128s / 128f / 192s / 192f / 256s / 256f |
|---|---|---|---|---|---|---|---|---|---|
| linux-x86_64 | 2.60x | 2.46x | 2.76x | 2.86x | 2.32x | 2.47x | 2.65x | 2.69x | 3.36x / 3.37x / 3.20x / 3.23x / 3.16x / 3.15x |
| windows-x86_64 | 2.75x | 4.63x | 2.07x | 2.11x | 2.48x | 2.52x | 3.08x | 2.65x | 3.27x / 3.27x / 3.16x / 2.61x / 3.13x / 3.14x |
| linux-arm64 | 2.55x | 2.48x | 2.73x | 2.83x | 2.33x | 2.55x | 2.70x | 2.67x | 3.46x / 3.46x / 3.21x / 3.21x / 3.17x / 3.17x |
| windows-arm64 | 2.30x | 2.19x | 2.47x | 2.62x | 2.06x | 2.29x | 2.42x | 2.47x | 3.15x / 3.18x / 3.04x / 3.04x / 2.98x / 2.97x |
| macos-arm64 | 2.99x | 2.87x | 3.50x | 3.86x | 2.73x | 1.63x | 4.08x | 4.94x | 4.61x / 5.73x / 3.69x / 2.61x / 3.87x / 4.22x |

The same, run 51107119165:

| Platform (runner) | Processor | 128s sign | 128s verify | 128f sign | 128f verify |
|---|---|---|---|---|---|
| linux-x86_64 (`ubuntu-24.04`) | AMD EPYC 9V74 | 131.131 / 434.300 (3.31x) | 0.127 / 0.444 (3.50x) | 6.263 / 20.736 (3.31x) | 0.370 / 1.246 (3.37x) |
| windows-x86_64 (`windows-2022`) | AMD EPYC 7763 | 169.831 / 564.723 (3.33x) | 0.167 / 0.548 (3.29x) | 7.899 / 26.298 (3.33x) | 0.506 / 1.623 (3.21x) |
| macos-x86_64 (`macos-15-intel`) | Intel Core i7-8700B, **no SHA-NI** | - / 791.961 | - / 0.654 | - / 32.614 | - / 2.202 |
| linux-arm64 (`ubuntu-24.04-arm`) | Arm, CPU part 0xd84 (Neoverse-V3) | 121.874 / 323.756 (2.66x) | 0.131 / 0.308 (2.36x) | 5.838 / 15.535 (2.66x) | 0.347 / 0.942 (2.71x) |
| windows-arm64 (`windows-11-arm`) | ARMv8 Family 8 Model D84 | 140.070 / 357.737 (2.55x) | 0.155 / 0.368 (2.37x) | 6.789 / 17.222 (2.54x) | 0.427 / 1.063 (2.49x) |
| macos-arm64 (`macos-15`) | Apple M1 (Virtual) | 100.816 / 469.059 (4.65x) | 0.104 / 0.453 (4.36x) | 4.947 / 22.585 (4.57x) | 0.306 / 1.329 (4.34x) |

| Platform (speed-up) | 192s sign | 192s verify | 192f sign | 192f verify | 256s sign | 256s verify | 256f sign | 256f verify | keygen 128s / 128f / 192s / 192f / 256s / 256f |
|---|---|---|---|---|---|---|---|---|---|
| linux-x86_64 | 2.58x | 2.50x | 2.75x | 2.79x | 2.32x | 2.51x | 2.64x | 2.85x | 3.45x / 3.39x / 3.22x / 3.22x / 3.16x / 3.16x |
| windows-x86_64 | 2.80x | 4.62x | 3.58x | 2.75x | 2.43x | 2.50x | 2.86x | 2.82x | 3.29x / 3.27x / 3.19x / 2.60x / 2.69x / 6.50x |
| linux-arm64 | 2.19x | 2.05x | 2.29x | 2.34x | 2.04x | 2.20x | 2.27x | 2.24x | 2.68x / 2.68x / 2.55x / 2.56x / 2.54x / 2.53x |
| windows-arm64 | 2.07x | 1.90x | 2.18x | 2.29x | 1.88x | 1.96x | 2.12x | 2.18x | 2.60x / 2.62x / 2.55x / 2.56x / 2.45x / 2.49x |
| macos-arm64 | 3.24x | 2.96x | 3.54x | 3.55x | 2.91x | 3.07x | 3.47x | 3.45x | 4.89x / 4.67x / 4.32x / 4.35x / 4.21x / 4.30x |

SLH-DSA-SHA2-128s and -128f sign and verify: 3.2x to 3.5x faster on the x86-64 runners with
SHA-NI (AMD EPYC 9V74 and 7763); on the Linux and Windows arm64 runners 2.8x to 3.5x on the
processors with CPU part 0xd49 (Neoverse-N2) and 2.4x to 2.7x on those with 0xd84 (Neoverse-V3),
whose portable code is faster; 3.0x to 4.9x on the Apple M1 runner. The 192 and 256 sets mostly
1.9x to 3.6x (single values from 1.6x to 4.9x, and one key generation at 6.5x on a noisy
runner). The Intel macOS runner has no
SHA-NI and runs the portable code. On the development machine (Intel Core i9-13905H, MinGW-w64
GCC 13.2, `-O3`): 3.04x for SHA2-128s and 3.28x for SHA2-128f signing. The survey's estimate
of 3x to 4x for the SHA2-128 sets was an estimate; the values above are the measurements.

## Tests (tests/test_slhdsa.c, 2 to 3 min)

- Round trips for all 12 sets: pure signing, tampered message, R, signature body, PK.root, wrong
  length, pure-vs-internal domain separation, empty message, ctxlen 256 / invalid pre-hash /
  NULL-with-length rejected, RNG failure in `keypair`, `sign`, `sign_ctx` and `hash_sign` (outputs
  wiped). The six `f` sets additionally run random round trips of the context, deterministic,
  pre-hash and internal interfaces (7 more signatures). **For the six `s` sets this second half is
  left out** (an `s` signature is 10 to 20 times slower): it exercises only the parameter-independent
  wrapper code (formatting of M', choice of opt_rand), and every one of these interfaces is checked
  bit-exactly for every `s` set by the ACVP sigGen vectors below, so no `s`-set code path is
  without a known-answer check.
- NIST ACVP vectors from https://github.com/usnistgov/ACVP-Server tag `v1.1.0.44`,
  `gen-val/json-files/SLH-DSA-{keyGen,sigGen,sigVer}-FIPS205` (prompt + expectedResults, sigVer reasons
  from internalProjection), trimmed to 1.8 MB in `tests/kat/slhdsa/` by a Python converter
  (`python -I`, fixed paths; kept outside the repo):
  - `slhdsa_keygen.txt`: first 4 vectors of each of the 12 sets (48).
  - `slhdsa_siggen.txt`: 60 vectors; every `f` set: pure det ×2, pure hedged ×2, internal det/hedged,
    pre-hash det/hedged; SHA2-128s and SHAKE-128s: pure det/hedged, internal det, pre-hash hedged;
    192s/256s: one pure deterministic each. Expected signatures are stored as length + SHA-256 digest;
    every produced signature is also verified. Hedged external vectors inject `additionalRandomness`
    through `nc_randombytes_set_hook()`.
  - `slhdsa_sigver.txt`: 38 cases, all 12 sets; SHA2-128s / SHAKE-128s cover valid pure/pre-hash/internal
    plus all 6 negative reasons (modified message, modified R / SIGFORS / SIGHT, too small, too large);
    the other sets one valid and one negative case each.
  - `slhdsa_siggen_ext.txt` (0.3 MB, 57 further vectors from the same ACVP file, no overlap):
    HashSLH-DSA with **all 12 pre-hash functions** (SHA2-128f deterministic, SHAKE-128f hedged; the
    first file lacked SHA2-224, SHA3-224 and SHA3-384 entirely), and for each of SHA2-192s, SHA2-256s,
    SHAKE-192s, SHAKE-256s: pure hedged, internal deterministic, internal hedged, pre-hash
    deterministic, pre-hash hedged; for the two 128s sets internal hedged and pre-hash deterministic.
    With both files every `s` set has bit-exact vectors for pure (det + hedged), internal (det +
    hedged) and pre-hash signing; the test fails if a pre-hash function or an interface is missing.
    A third block of 11 vectors (added 2026-12-30 with the pre-hash strength rule, converted the
    same way and checked against two records already in the file): one pre-hash vector with a
    strong enough pre-hash for every set and variant (det / hedged) whose pre-hash vectors all use
    a weaker one: SHA2-192s and SHAKE-256s (det and hedged), SHA2-256s, SHA2-256f, SHAKE-256f,
    SHAKE-128s (det), SHA2-192f, SHAKE-192f, SHAKE-192s (hedged). The interface coverage above
    therefore holds with the refusals.
  - `slhdsa_sigver_ext.txt` (0.2 MB, 7 vectors, 128s sets): HashSLH-DSA sigVer cases for SHA2-224,
    SHA3-224 and SHA3-384 (1 valid, 6 invalid).
  - **Expected refusals.** 23 pre-hash vectors pair a set with a pre-hash weaker than it (see
    "Minimum strength of the pre-hash"): `slhdsa_siggen.txt` 4 (SHA2-256f/SHA3-256,
    SHAKE-256f/SHA2-384, SHA2-192f/SHA2-256, SHAKE-192f/SHA2-512/256), `slhdsa_siggen_ext.txt` 13
    (all six 224-bit vectors of the 128f sets; SHA2-192s/SHA2-224, SHA2-192s/SHA2-256,
    SHA2-256s/SHA3-224, SHAKE-192s/SHAKE-128, SHAKE-256s/SHA2-512/224, SHAKE-256s/SHA2-512/256,
    SHAKE-128s/SHA2-224), `slhdsa_sigver.txt` 1 (tc 351, SHAKE-128s/SHA2-512/224, a valid
    signature), `slhdsa_sigver_ext.txt` 5 (the five 224-bit vectors, one of them valid). The test
    requires signing to fail on them (no RNG request, signature zeroed) and verification to fail
    whatever the expected result, and checks the number per file, so none is dropped silently.
    The pre-hash functions with a signed vector are the nine accepted on some set; the three
    224-bit ones occur only as refusals.
  - Status: all 210 vectors give the expected result (187 known answers, 23 refusals), on the hardware
    and on the portable SHA-256 compression.
- **Pre-hash strength policy**, every set × every pre-hash function (`prehash_policy`):
  refused combinations fail in `hash_sign` and `hash_sign_deterministic` without an RNG request
  (signature zeroed) and in `hash_verify` - on the `f` sets for a signature that FIPS 205 Alg. 25
  without the rule accepts (`sign_internal` over M' = 1 || |ctx| || ctx || OID || PH(m) built by
  the test with `nc_hash`, `verify_internal` accepts it); accepted combinations on the `f` sets
  round-trip and verify with `verify_internal` over the test's M'. On the `s` sets only the
  refusals run (a signature costs seconds); the accepted ones there are covered by the ACVP
  vectors, and the rule depends on n only.
- **Both SHA-256 compressions.** `slhdsa` runs all of the above on the compression the library
  selects and prints it (`hardware SHA-256 compression (nc_hash, used by slhdsa-c's SHA-256):
  x86-64 SHA-NI; selected ...`, or `NOT TESTED in this run` where there is none); where that is
  the hardware one, a differential test follows: the compression function on 3000 states
  (random, all-zero, all-one), slhdsa-c's SHA-224 / SHA-256 against `nc_hash`'s portable code on
  858 messages (every length 0 to 300, 28 edge lengths at an odd address, 100 random lengths up to
  20000 bytes; one-shot on both compressions, incremental with the compression chosen at random
  for every call, and a copy of the context continued on either), and for each of the six SHA2
  sets keygen, deterministic and hedged signing (1 message for the `s` sets, 3 for the `f` sets)
  on both, which must give the same bytes, each signature verified on the other compression and
  a modified one rejected on both; finally HashSLH-DSA with SHA2-256 on SLH-DSA-SHA2-128f and
  SLH-DSA-SHAKE-128f (whose pre-hash uses the same SHA-256; SHA2-224, refused as a pre-hash, is
  compared through slhdsa-c's SHA-224 itself).
  `slhdsa_cpu_env` runs the round trips and all vectors again with `NC_CPU_DISABLE=sha_ni,sha2`
  in its environment; the portable compression must then be selected.
- `slhdsa_bench`: keygen, sign and verify of the six SHA2 sets on both compressions (fails only
  on a wrong result, never because of a time).
- `slhdsa_hw_disasm`: `tools/ct/disasm_audit.py --absent` on `libnc_slhdsa.a` (no SHA-256
  instruction in it, see "Constant time"); registered wherever `hash_hw_disasm` is.

## Constant time

SLH-DSA needs no declassification of secret values. The markings that exist (upstream's
`SLH_CT_TESTING_DECLASSIFY` and one in the wrapper) all concern public values:
the randomizer R (first n bytes of the signature), the FORS public key and the intermediate XMSS
roots (recomputed by every verifier from the signature), PK.root during keygen, and the public half
`PK.seed || PK.root` of the secret-key encoding (`nc_slhdsa_api.c`). `ct_check` targets:
`slhdsa_sha2_128f`, `slhdsa_shake_128f` (keygen + sign + verify); since the hardware SHA-256
compression, `slhdsa_sha2_128f` forces the portable compression and `slhdsa_sha2_128f_hw` runs
the hardware one (below).

Results (WSL Ubuntu, gcc 15.2, Valgrind memcheck, `-O2 -g`):
- `NC_CT_MODE=normal`: `slhdsa_sha2_128f` and `slhdsa_shake_128f` — **0 errors**.
- `NC_CT_MODE=strict` (all markings ignored): keygen clean; signing reports only branches in
  `sha2_256_chain`/`shake_chain` (WOTS+ chain lengths), `fors_pk_from_sig` (FORS index bits) and
  `xmss_pk_from_sig` (auth-path order). All are functions of the message digest (from the public R) and
  of the FORS / XMSS roots that every verifier recomputes from the signature, i.e. exactly the
  declassified public values; no finding depends on SK.seed / SK.prf alone.

**Hardware SHA-256 compression** (`docs/CT_EVIDENCE.md`, section 13). The code that runs is
`sha256_hw_blocks` of `nc_hash` (straight-line, audited on the machine code by `hash_hw_disasm`,
section 11 there) and, around it, the in-place conversion of the state between big-endian and
native words (byte swaps of the whole chaining value, no branch, no data-dependent address) and
one branch on the CPU feature set. `slhdsa_hw_disasm` fails if `libnc_slhdsa.a` contains any
SHA-256 instruction, so slhdsa-c cannot have an unaudited hardware compression of its own.
Results of `ct-evidence` run 51093547093 (commit `474405e`):
- Valgrind 3.28.1, normal mode: `slhdsa_sha2_128f` 0 contexts in all four jobs (linux-arm64 and
  linux-x86_64, zig 0.17.1 and GCC 13.3); `slhdsa_sha2_128f_hw` 0 contexts on linux-arm64 (zig and
  GCC, on the ARMv8 SHA-256 instructions) and "not available here" on linux-x86_64, where
  memcheck does not see SHA-NI.
- dudect, release compiler, six platforms, three runs at `normal` and four analysis passes at
  `thorough`: `slhdsa_sha2_128f_sign` (portable) at most 4.13, `slhdsa_sha2_128f_sign_hw` above
  the threshold of 4.5 once, 4.71 in one unprimed pass on linux-arm64, in which the null controls
  of ML-KEM were flagged as well (8.07 and 15.63); otherwise at most 3.01.
- With more samples (runs 51101331169 and 51116837741) both targets are flagged on the
  Neoverse-N2 runners (linux-arm64, and the Cobalt 100 of windows-arm64), primed passes
  included, up to 21.39 (portable) and 9.57 (hardware); the new control with one key
  (`_null`) is clean, the one with two fixed keys (`_fix2`) is flagged too, so the time depends
  on the key. Counted cause, in section 13 there: the number of WOTS+ chain steps of a signature
  (FIPS 205, Algorithm 7) depends on the values signed in the hypertree, which are public
  (verification recomputes them). Whether that is the whole measured difference was not shown.
- Strict and audit modes were not run for the new target; the SHA2 sets other than 128f were not
  measured (they run the same compression).
