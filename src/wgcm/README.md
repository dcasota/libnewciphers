# wgcm — wide GCM over Rijndael-256  (**PROVISIONAL — not a NIST-specified construction**)

Target `nc_wgcm` (links `nc_rijndael256`), header `include/nc_wgcm.h`. Original libnewciphers code.
**No NIST draft text, exact definition or test vectors exist** (as of 2026-12). Every vector shipped
here is either from our own independent model or a third-party *hash-level* vector — none are NIST's.

## Sources (all read in full for this revision)
- **[NIST-2PD]** SP 800-38D Rev. 1 second pre-draft call for comments, 2026-06-01:
  https://csrc.nist.gov/pubs/sp/800/38/d/r1/2prd — wGCM on a 256-bit-block cipher (Rijndael-256); "192 bits as
  the default IV length", "the remaining 64 bits of the IV block … to the message block counter"; deterministic IV:
  "fixed field of 96 bits and an invocation field of 96 bits"; random IV: 192-bit random field (free field?);
  "a limit of 2^64 wGCM invocations per key" (question); tags "e.g., 128, 192, or 256 bits"; wide-GHASH: "a
  suitable polynomial of degree 256 … on 256-bit blocks", output truncated; concat-GHASH (weaker bounds).
  It fixes **no** polynomial, bit/byte order, J0, increment function, length encoding or length limits.
- **[CR]** Comments received (2026-09-01):
  https://csrc.nist.gov/files/pubs/sp/800/38/d/r1/2prd/docs/sp-800-38Dr1-2nd-prredraft-comment-received-090126.pdf
  - **#10 Degabriele, Gilcher, Govinden, Paterson (DGGP)**, p. 31–36: benchmark "Classical Polynomial 256 … that
    uses little-endian byte orientation and the irreducible polynomial x^256 + x^10 + x^5 + x^2 + 1"; explicitly
    *not* the Montgomery representation of POLYVAL ("simpler description of field multiplication"). They do not
    define padding, length block or the AEAD around it; no vectors. (They also suggest 1-MHP-NMH — not implemented.)
  - **#11 Avanzi**, p. 37: for 256-bit chunks "the primitive polynomial p(X) = X^256 + X^254 + X^251 + X^246 + 1",
    with "p', the inverse of p(X) modulo X^256 … X^254 + X^251 + X^246 + 1" (a Montgomery constant), in the
    context of naming the "POLYVAL-like" function MHASH (Montgomery hash). No vectors.
  - **#4 Microsoft**, p. 11–14: single 256-bit tag; fixed 192-bit nonce only; deterministic IV 128-bit fixed +
    64-bit invocation field, integer counter, "explicitly specifying endianness"; 256-bit polynomial with "bit
    endianness in a way that avoids unnecessary byte shuffling". No concrete polynomial.
  - **#5 Ericsson (Preuß Mattsson)**, p. 15–22: against big-endian GHASH and degree 256; prefers a
    "wide-POLYVAL construction based on a high-performance trinomial" of lower degree, fresh per-nonce
    authentication keys. No concrete definition chosen.
  - #2 QUBITRONIX: keep fixed 192-bit IV + 64-bit counter; 96/96 split sufficient; 2^64 invocations; tags 128/256.
  - #13 Inoue–Iwata–Minematsu (GCM over generic n): GHASH input pad(A) ‖ pad(C) ‖ |A|_{n/2} ‖ |C|_{n/2}.
- **[NS]** Nath & Sarkar, "Poly Versus Polyval" (arXiv 2610.41565 / ePrint 2026/2707, Nov 2026) and code
  https://github.com/kn-cs/poly_vs_polyval (commit `c954da3c`): define Poly over f = x^256+x^10+x^5+x^2+1 (usual
  reduction, no bit reversal) and Polyval over p = x^256+x^254+x^251+x^246+1 ("the reciprocal of" f, Montgomery
  reduction: Polyval(H; M) = Horner with H·x^-256), little-endian memory layout, and **publish 2 × 2296 hash
  vectors** (Sage-generated). These pin down exactly the DGGP and AVANZI hash conventions below.

## Profiles (`NC_WGCM_PROFILE_*`) — only the 256-bit hash differs

| Profile | Field polynomial | Block → element | Multiply | Length block | Basis |
|---|---|---|---|---|---|
| `WGHASH` (**default**, stable; = this module's pre-2026-12 behaviour) | f = x^256+x^10+x^5+x^2+1 | SP 800-38D bit order: bit 0 = MSB of byte 0 = x^0 | Y ← (Y⊕X)·H mod f | [bits(A)]₁₂₈ ‖ [bits(C)]₁₂₈ big-endian | our direct generalisation of SP 800-38D (f from DGGP) |
| `DGGP` | f | 32-byte block = little-endian integer, bit i = x^i | Y ← (Y⊕X)·H mod f (ordinary reduction) | LE128(bits(A)) ‖ LE128(bits(C)) | DGGP #10 (poly + orientation + non-Montgomery); = [NS] Poly-256 |
| `AVANZI` | p = x^256+x^254+x^251+x^246+1 | little-endian integer, bit i = x^i | Y ← dot(Y⊕X, H), dot(a,b) = a·b·x^-256 mod p | LE128(bits(A)) ‖ LE128(bits(C)) | Avanzi #11 (poly, MHASH/POLYVAL-like Montgomery); = [NS] Polyval-256; RFC 8452 POLYVAL widened |

Verified facts (model `check`): f and p are irreducible **and primitive**; p = rec₂₅₆(f); Avanzi's p' satisfies
p·p' ≡ 1 mod X^256; `AVANZI`(H, X) = ByteRev(`WGHASH`(mulX(ByteRev H), ByteRev X…)) (the RFC 8452 App. A identity,
[NS] Thm. 1); `DGGP`(H, X) = BitRevPerByte(`WGHASH`(BitRevPerByte(H), …)).
Note: with empty A and C every profile hashes the all-zero length block to S = 0, so the tags coincide there.

## Decision table

| Parameter | NIST-fixed? | Respondent proposals (who) | Our choice |
|---|---|---|---|
| Block cipher | yes: 256-bit block, Rijndael-256 | — | Rijndael-256, 256-bit key only |
| IV length | proposed default 192 bits | fixed 192 only (Microsoft, QUBITRONIX, Chowdhury) | exactly 24 bytes, no hashed IVs |
| Counter field | proposed: remaining 64 bits of the IV block | — | J0 = IV ‖ [1]₆₄; data from inc₆₄(J0) |
| Counter endianness / increment | no | "explicitly specify endianness" (Microsoft) | big-endian, inc₆₄ mod 2^64 (SP 800-38D inc_s), all profiles |
| Hash key | no | fresh per-nonce keys (Ericsson) | H = E_K(0^256), read in the profile's orientation |
| Hash construction | proposed wide-GHASH (vs concat-GHASH) | wide-GHASH (most); wide-POLYVAL (Ericsson); 1-MHP-NMH (DGGP) | wide polynomial hash, 3 profiles; no concat-GHASH |
| Polynomial | "suitable degree 256", not given | x^256+x^10+x^5+x^2+1 (DGGP); x^256+x^254+x^251+x^246+1 (Avanzi); lower-degree trinomials (Ericsson) | f (WGHASH, DGGP), p (AVANZI) |
| Bit/byte order | no | little-endian (DGGP, Ericsson); avoid byte shuffles (Microsoft) | GCM order (WGHASH); LE (DGGP, AVANZI) |
| Multiplication | no | classical (DGGP); Montgomery/MHASH (Avanzi) | per profile, see table above |
| Length block | no | — (Inoue et al.: \|A\|_{n/2} ‖ \|C\|_{n/2} for generic GCM) | 2 × 128-bit bit lengths; BE (WGHASH) / LE (DGGP, AVANZI) |
| Tag | "e.g. 128, 192, 256" | 256 only (Microsoft); 128 + 256 (QUBITRONIX) | t ∈ {16, 24, 32} bytes = prefix of E_K(J0) ⊕ S |
| Deterministic IV | proposed 96-bit fixed ‖ 96-bit invocation | 128 ‖ 64 (Microsoft); 96/96 enough (QUBITRONIX) | `nc_wgcm_ivgen_init_deterministic`: fixed₉₆ ‖ BE96 counter from 0 |
| Random IV | proposed 192-bit random field | no free field (Microsoft, QUBITRONIX) | `nc_wgcm_ivgen_init_random`: 192 random bits |
| Invocations / key | question: 2^64 | 2^64 sufficient (Microsoft, QUBITRONIX) | generator refuses after 2^64 − 1 IVs |
| Max plaintext | implied by 64-bit counter | ~2^64 blocks (QUBITRONIX) | ≤ 2^64 − 2 blocks (counter 2 … 2^64−1) |
| Max AAD / hash input | no | total-data limit (QUBITRONIX) | AAD ≤ 2^64 − 1 blocks; AAD + C + 1 ≤ 2^64 blocks |

## Implementation
- Constant time: Rijndael-256 from `nc_rijndael256` (bitsliced S-box). Each GF(2^256) multiply is a fixed
  256-iteration loop on four 64-bit words using all-ones/zero masks: SP 800-38D Algorithm 1 (WGHASH),
  MSB-first shift-and-reduce (DGGP), LSB-first bit-serial Montgomery (AVANZI). No tables, no branches on H or
  data; the profile number is public. The masks pass through an optimization barrier
  (`WGCM_CT_OPAQUE`, as in the accordion code and the Rust port) so that a compiler cannot turn a
  masked XOR into a branch on a secret bit. Tag check is a no-early-exit OR; only the verdict is declassified for the
  Valgrind checker (`NC_CT_DECLASSIFY`, public by design). Wipes use `nc_memzero()`.
- Public symbols: `nc_wgcm_encrypt`/`_decrypt` (default profile), `nc_wgcm_encrypt_profile`/`_decrypt_profile`,
  `nc_wgcm_hash` (raw profile hash, for interop tests), `nc_wgcm_ivgen_init_deterministic`/`_init_random`/`_next`.

## Tests (`tests/test_wgcm.c`) and vector provenance
1. `tests/kat/wgcm/wgcm_model_vectors.txt`: 15 AEAD vectors per profile (12 lengths/tag sizes + 3 deterministic-IV
   invocations) from `tools/wgcm_model.py` — **independent model, not NIST**: Rijndael-256 from Cohen's
   rijndael.py, pure-integer GF(2)[x] arithmetic (Montgomery via an explicit inverse of x^256 mod p). The WGHASH
   lines are byte-identical to the previous `wgcm_provisional_model.txt` (default profile unchanged).
2. `tests/kat/wgcm/nath_sarkar_hash_vectors.txt`: 16 + 16 **third-party published** [NS] Poly-256 / Polyval-256
   vectors (subset; the model reproduces all 2 × 2296; SHA-256 of the source files recorded in the header),
   checked against `nc_wgcm_hash` for DGGP / AVANZI. No respondent to [CR] published vectors.
3. Round trip (13 lengths × 3 tags × 3 profiles, in place), tamper (C, A, tag, IV, wrong profile) → reject + zeroed
   output; parameter checks; IV generator layout, random IVs, invocation limit.
Regenerate: `python -I tools/wgcm_model.py aead`; `… verify` re-checks the KAT files; `… ns` needs a checkout of
poly_vs_polyval (commit c954da3c) at `tools/poly_vs_polyval/` (fixed location; not shipped).
Constant time: `tests/ct/ct_check.c` targets `wgcm`, `wgcm_wghash`, `wgcm_dggp`, `wgcm_avanzi`.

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
