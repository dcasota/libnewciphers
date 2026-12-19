# nc_wgcm

Native Rust port of `../../src/wgcm`: wGCM, "wide" GCM over Rijndael-256. No FFI,
`#![forbid(unsafe_code)]`; depends on `nc_common` and `nc_rijndael256`.

**PROVISIONAL. This is not a NIST-specified construction and no NIST test vectors exist.** NIST's
SP 800-38D Rev. 1 second pre-draft call for comments only proposes wGCM and leaves the
polynomial, the bit and byte order, J0, the counter increment and the length encoding open. The
C library, and so this port, offers the respondents' proposals as named profiles. Ciphertexts
will not interoperate with a future NIST wGCM unless NIST makes the same choices. Do not use it
for production data.

## Ported (everything in `include/nc_wgcm.h`)

Common to all profiles: key 32 bytes, IV 24 bytes, H = E_K(0^256), J0 = IV || [1]_64, 64-bit
big-endian block counter, tag = first 16, 24 or 32 bytes of E_K(J0) xor S.

| Profile | 256-bit hash |
|---|---|
| `Profile::Wghash` (default) | f = x^256 + x^10 + x^5 + x^2 + 1, SP 800-38D bit order, big-endian length block |
| `Profile::Dggp` | same f, little-endian blocks ("Classical Polynomial 256"), little-endian length block |
| `Profile::Avanzi` | p = x^256 + x^254 + x^251 + x^246 + 1, POLYVAL-like Montgomery form, length block as DGGP |

| C | Rust |
|---|---|
| `nc_wgcm_encrypt`, `nc_wgcm_decrypt` | `wgcm_encrypt(key, nonce, aad, pt, ct, tag)`, `wgcm_decrypt(key, nonce, aad, ct, pt, tag)` |
| `nc_wgcm_encrypt_profile`, `nc_wgcm_decrypt_profile` | `wgcm_encrypt_profile(profile, ...)`, `wgcm_decrypt_profile(profile, ...)`, and the in-place forms `wgcm_encrypt_profile_in_place`, `wgcm_decrypt_profile_in_place` |
| `nc_wgcm_hash` | `wgcm_hash(profile, h, blocks)` |
| `nc_wgcm_ivgen`, `_init_deterministic`, `_init_random`, `_next` | `IvGen::init_deterministic(fixed)`, `IvGen::init_random()`, `ivgen.next()` (and free functions `wgcm_ivgen_*`) |
| `NC_WGCM_PROFILE_*` (integers) | `enum Profile`; `Profile::from_id(i32)` rejects unknown identifiers with `NcError::InvalidInput` |

The tag length is the length of the `tag` slice. Wrong key, nonce, tag or buffer lengths give
`NcError::InvalidLength`; a tag mismatch gives `NcError::VerificationFailed`. In both cases the
plaintext buffer is zeroed, as in C. The IV generators issue fixed (96 bits) || invocation
counter (96 bits, big-endian), or 192 random bits from `nc_common::randombytes`, and refuse once
2^64 - 1 IVs were issued.

## Differences from the C library

- `IvGen::next` returns the IV instead of filling a zeroed buffer on failure.
- The length limits of the C code (at most 2^64 - 2 data blocks, and so on) are checked the same
  way; with a 64-bit `usize` they cannot be reached.
- The counter mode encrypts four counter blocks per pass of the bitsliced cipher. The outputs
  are identical.

## Constant time

Rijndael-256 is table-free. Each of the three GF(2^256) multiplications is the fixed
256-iteration shift-and-reduce loop of the C code, driven by masks: no tables, no branches on H
or on the data. All masks pass through `nc_common::ct::value_barrier_u64`, so that the optimizer
does not turn `z ^= m & y` into a branch on a secret bit (the problem that was found in the C
accordion code). The tag comparison accumulates the XOR of all tag bytes without an early exit,
reduces it to one bit without branching, and only that bit (accept or reject) is declassified.
The profile and all lengths are public.

The barrier is `std::hint::black_box`, a best-effort barrier. The Rust port has NOT been checked
with Valgrind or dudect.

## Tests (`cargo test --release -p nc_wgcm`): all pass

- `../../tests/kat/wgcm/wgcm_model_vectors.txt` (independent Python model of the C project):
  45 of 45 AEAD vectors (WGHASH 15, DGGP 15, AVANZI 15), encryption and decryption;
- `../../tests/kat/wgcm/nath_sarkar_hash_vectors.txt` (published Nath-Sarkar Poly-256 and
  Polyval-256 vectors): 32 of 32 (DGGP 16, AVANZI 16);
- per profile: round trips for 16 lengths from 0 to 1100 bytes and the three tag lengths, in
  place and out of place; a modified ciphertext, AAD, tag, nonce or profile is rejected and the
  output is zeroed; wrong lengths are errors;
- IV generators: deterministic layout, random IVs, the invocation limit;
- `ivgen_rng_failure`: a failing RNG (`nc_common::set_randombytes_try_hook`) makes the random IV
  generator return `NcError::Rng` without issuing an IV or advancing its counter; the
  deterministic generator and the AEAD never ask for randomness.

## Interface properties (audit 2026-12)
- **One-shot only.** There is no incremental interface: the whole message is passed in one call
  (in place is supported). Decryption needs the complete ciphertext because the tag is verified
  first.
- **The tag is verified before anything is decrypted.** On a mismatch no keystream is applied and
  the output buffer is zeroed; unverified plaintext never exists in the caller's buffer. (Earlier
  revisions decrypted first and wiped afterwards.)
- **Accepted sizes:** key 32 bytes, nonce exactly 24 bytes, tag 16, 24 or 32 bytes. Nothing else is
  accepted; there are no short tags and no hashed nonces.
- **Limits.** Per message: at most 2^64 - 2 blocks (enforced; the 64-bit counter cannot wrap).
  Per key: the stateless calls cannot count invocations, so the limit of 2^64 - 1 invocations and
  the uniqueness of nonces are enforced only when nonces come from the IV generator. A caller that
  supplies its own nonces is responsible for both. No per-key data limit has been set by NIST.
