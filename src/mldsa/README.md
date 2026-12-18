# ML-DSA (FIPS 204) — libnewciphers integration

- **Standard:** FIPS 204, *Module-Lattice-Based Digital Signature Standard*, final (August 2024).
- **Upstream:** pq-code-package **mldsa-native**, https://github.com/pq-code-package/mldsa-native,
  release tag **`v2.1.0`** (2026-11-26), commit **`c9999d77599a9f0f0281ad745ad59a83f177b22c`**.
- **License:** `Apache-2.0 OR ISC OR MIT` (all vendored files; see `LICENSE`, copied from upstream).
  mldsa-native is a fork of the public-domain Dilithium reference implementation.

## Parameter sets

| Set       | NIST category | pk (B) | sk (B) | sig (B) | API prefix       |
|-----------|---------------|--------|--------|---------|------------------|
| ML-DSA-44 | 2             | 1312   | 2560   | 2420    | `nc_mldsa_44_`   |
| ML-DSA-65 | 3             | 1952   | 4032   | 3309    | `nc_mldsa_65_`   |
| ML-DSA-87 | 5             | 2592   | 4896   | 4627    | `nc_mldsa_87_`   |

API (`include/nc_mldsa.h`), per set:
- `keypair` / `sign` / `verify` — pure ML-DSA (Alg. 1–3) with an **empty context**; hedged signing
  (rnd = 32 bytes from `nc_randombytes()`); detached, fixed-length signatures; `verify` rejects any
  other signature length (FIPS 204 §3.6.2).
- `sign_ctx` / `verify_ctx` — same with a context string of 0..255 bytes; `ctxlen > 255` → error.
- `keypair_internal(pk, sk, xi)`, `sign_internal(sig, siglen, M', M'len, rnd, sk)`,
  `verify_internal(sig, siglen, M', M'len, pk)` — Alg. 6–8 for ACVP/KAT testing (all-zero rnd =
  deterministic variant). M' is passed pre-formatted (pure: `0x00 || ctxlen || ctx || M`).
- Errors (RNG failure, bad lengths, `MLD_ERR_*` from upstream) return `NC_ERR`; failed signing
  leaves an all-zero signature and `*siglen = 0`; failed keygen zeroizes pk and sk.
Not exposed: HashML-DSA (pre-hash), external-mu, `pk_from_sk`.

## Build / what was changed

- Vendored (`upstream/`): `mldsa/mldsa_native.{c,h}`, `mldsa/src/*.{c,h,inc}`, `mldsa/src/fips202/*.{c,h}`.
  **Not vendored:** `native/` arithmetic and FIPS-202 backends (AVX2, AArch64, RV, MVE),
  `mldsa_native_asm.S`, upstream default config, tests, proofs, examples.
- `nc_mldsa.c` is a single translation unit that includes `mldsa_native.c` three times
  (ML-DSA-44 with the shared code, then 65 and 87), as in upstream
  `examples/monolithic_build_multilevel`, followed by the `nc_mldsa_*` wrappers.
- `nc_mldsa_config.h` (`MLD_CONFIG_FILE`): `MLD_CONFIG_MULTILEVEL_BUILD`, namespace prefix
  `nc_mldsa_up` (upstream's own namespace mechanism), `MLD_CONFIG_INTERNAL_API_QUALIFIER static` and
  `MLD_CONFIG_EXTERNAL_API_QUALIFIER static __attribute__((unused))` → **every upstream function is
  static**; `libnc_mldsa.a` exports exactly the 24 `nc_mldsa_{44,65,87}_*` functions
  (`nm -g --defined-only build-mldsa/src/mldsa/libnc_mldsa.a | grep -v ' nc_mldsa_'` prints only the
  member header). Custom hooks: `mld_zeroize` → `nc_memzero()`, `mld_randombytes` → `nc_randombytes()`
  (failure → `MLD_ERR_RNG_FAIL` → `NC_ERR`). `MLD_CONFIG_CT_TESTING_ENABLED` iff `NC_CT_TESTING`.
- **Upstream edits** (only these):
  1. `upstream/src/common.h`: `MLD_CT_TESTING_SECRET/DECLASSIFY` map to `NC_CT_SECRET/NC_CT_DECLASSIFY`
     (`include/nc_ct.h`) instead of including `<valgrind/memcheck.h>` directly.
  2. `upstream/src/sign.c`, `upstream/src/poly_kl.c`: comment-only `/* libnewciphers: ... */` lines in
     front of each declassification citing FIPS 204 / the upstream reference.
- `CMakeLists.txt` links `nc_mldsa` into `ct_check`/`ct_audit` via `cmake_language(DEFER)` when
  `NC_CT_TESTING` is on (the root `NC_ALL_TEST_NEEDS` list does not include ML-DSA).

## Tests (`tests/test_mldsa.c`, CTest `mldsa`)

1. Round trips ×4 per set (empty and 0/85/170/255-byte contexts), tamper rejection (message, length,
   signature bytes incl. hint area, siglen ±1, pk, context changed/dropped/shortened), hedged
   signatures differ, ctx of 256 bytes rejected with zeroized output, RNG failure propagated by
   `sign` and `keypair` with wiped outputs.
2. **NIST ACVP vectors** — usnistgov/ACVP-Server commit `975de31eb83d87039ec88934fdc47d8c312b892d`
   (tag v1.1.0.43, the version mldsa-native v2.1.0 tests against), `gen-val/json-files/ML-DSA-{keyGen,sigGen,sigVer}-FIPS204/internalProjection.json`,
   trimmed (1.4 MB) and converted to a line format in `tests/kat/mldsa/` by a one-off
   `python -I` script (fixed paths, no argv):
   - `mldsa_keygen.txt`: 12 vectors (4 per set), ξ → pk, sk byte-exact.
   - `mldsa_siggen.txt`: 42 vectors, all three sets × {deterministic, hedged} × {external/pure with
     context (incl. ctxlen 0 and 255), internal (M')}. External vectors run through the public
     `sign_ctx` (rnd delivered via `nc_randombytes_set_hook`), `sign` (if ctx empty), and
     `sign_internal` on a locally formatted M'; every signature is also verified.
   - `mldsa_sigver.txt`: 30 vectors, per set and interface one valid + each failure reason
     (modified message / commitment / z / hint) → 6 valid, 24 invalid.
   Not covered: HashML-DSA (`preHash`) and external-mu groups (not exposed by the API).
   The parser validates every hex length against fixed buffer caps before decoding, and all
   lengths against the parameter set before use. **Status: all 84 vectors pass.**

## Constant time (`tests/ct/ct_check mldsa44|mldsa65|mldsa87`, keygen + sign)

Secrets: ξ (poisoned RNG) and sk; rnd for hedged signing is poisoned too. Upstream's own
declassification hooks (routed through `NC_CT_DECLASSIFY`) mark as public only:

| Site | Value | Justification |
|------|-------|---------------|
| `sign.c` keygen / sign | ρ | first field of pk (FIPS 204 Alg. 22 pkEncode) |
| `sign.c` keygen | pk | public output of Alg. 1/6 |
| `sign.c` `z_invalid` | reject bit of Alg. 7 line 23 (‖z‖∞ check) | rejection decision / iteration count may leak; the rejected z is never declassified and is wiped (§3.6.3). Upstream: [Round3_Spec §5.5] |
| `sign.c` `challenge_bytes` | c̃ (Alg. 7 line 15) | random-oracle output of a fresh commitment; part of the signature when accepted [Round3_Spec §5.5] |
| `sign.c` `w0_invalid`, `h_invalid` | reject bits of Alg. 7 lines 23 (r0) and 28 (ct0) | evaluated only after z was accepted; FIPS 204 §6.2 allows the [Round3_Spec §5.1] formulation |
| `sign.c` `w0`, `w1_packed` (accepted attempt only) | computable from (σ, pk); t0 not secret (FIPS 204 §6.1) |
| `sign.c` `sig` | σ, output of Alg. 7 line 33 |
| `sign.c` verify `cmp` | Boolean output of Alg. 8 |
| `poly_kl.c` `t_valid` | per-nibble rejection in RejBoundedPoly (Alg. 31/15) during keygen s1/s2 sampling | reveals which positions of the SHAKE256 stream were rejected, not accepted coefficients (upstream comment) |
| (`sign.c` pk_from_sk `check`, pk) | unreachable from the `nc_mldsa_*` API | — |

No division/modulo on secrets (upstream uses Barrett/Montgomery and constant-time selects).
Results (Valgrind memcheck, gcc 15.2 -O2, WSL Ubuntu): **normal mode 0 errors** for mldsa44/65/87.
**Strict mode** (declassifications ignored) reports only branches/addresses at the sites above:
ExpandA rejection (`poly.c` rej_uniform, from ρ), RejBoundedPoly (`poly_kl.c` rej_eta, `t_valid`),
SampleInBall (`poly_kl.c`, from c̃), the three reject branches in `sign.c` (z, r0, ct0) and
hint packing (`packing.c` pack_sig_h / `rounding.h` make_hint, from w0/w1 of the accepted attempt),
plus the return value derived from them — no finding outside the declassified values.
