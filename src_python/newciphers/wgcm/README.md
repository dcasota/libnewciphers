# wgcm: wide GCM over Rijndael-256 (PROVISIONAL)

Pure-Python port of `../../../src/wgcm` (C API: `include/nc_wgcm.h`). It imports
`newciphers.rijndael256`.

**wGCM is not a NIST-specified construction and no NIST test vectors exist.** NIST's
pre-draft fixes neither the polynomial, the bit order, J0, the counter increment nor the
length encoding. `src/wgcm/README.md` lists who proposed what and which choices are the
library's own. This port makes the same choices and adds none.

## Security statement

Pure Python cannot be made constant-time (big integers, table lookups and the interpreter
itself are data-dependent). The Python port is for study, testing and interoperability, not
for protecting secrets.

## What is ported

Key 32 bytes, IV exactly 24 bytes, tag 16, 24 or 32 bytes. H = E_K(0^256),
J0 = IV || [1]_64, 64-bit big-endian block counter, first data block at inc_64(J0),
tag = prefix of E_K(J0) xor S. The three profiles differ only in the 256-bit hash:

| Profile | Constant | Field polynomial | Block as field element | Multiplication | Length block |
|---|---|---|---|---|---|
| WGHASH (default) | `PROFILE_WGHASH` = 0 | x^256 + x^10 + x^5 + x^2 + 1 | SP 800-38D bit order | (Y xor X) * H | two 128-bit big-endian bit lengths |
| DGGP | `PROFILE_DGGP` = 1 | the same | little-endian integer | (Y xor X) * H | two 128-bit little-endian bit lengths |
| AVANZI | `PROFILE_AVANZI` = 2 | x^256 + x^254 + x^251 + x^246 + 1 | little-endian integer | (Y xor X) * H * x^-256 | as DGGP |

All three profiles, the raw hash and both IV generators are ported. Nothing is missing.

```python
from newciphers import wgcm

ct, tag = wgcm.wgcm_encrypt(key, nonce, aad, pt, taglen=32)        # default profile
pt = wgcm.wgcm_decrypt(key, nonce, aad, ct, tag)                   # NcError if the tag is wrong
ct, tag = wgcm.wgcm_encrypt_profile(wgcm.PROFILE_DGGP, key, nonce, aad, pt, 16)
pt = wgcm.wgcm_decrypt_profile(wgcm.PROFILE_DGGP, key, nonce, aad, ct, tag)
digest = wgcm.wgcm_hash(wgcm.PROFILE_AVANZI, h, blocks)            # raw hash, whole 32-byte blocks

g = wgcm.wgcm_ivgen_init_deterministic(fixed12)   # IV = fixed || 96-bit big-endian counter from 0
g = wgcm.wgcm_ivgen_init_random()                 # IV = 24 bytes from randombytes()
iv = wgcm.wgcm_ivgen_next(g)                      # NcError after 2^64 - 1 IVs
```

Differences from the C calling convention:

- Ciphertext and tag are returned as a pair. `decrypt` takes the tag length from the tag.
- A failed tag check raises `NcError` and returns nothing. C zeroes the output buffer.
- `wgcm_ivgen_next` raises `NcError` at the invocation limit. C zeroes the IV buffer.
- `aad`, `pt` and `ct` may be `None` for empty.
- `wgcm_encrypt` has a default `taglen` of 32.

The length limits of the header (at most 2^64 - 2 plaintext blocks, and so on) are
checked, but no Python buffer can reach them, so these checks are not tested.

## Implementation

`core.py`. Field elements are Python integers. One hash step multiplies by H through a
256-entry table of unreduced products, then reduces: two folds for
x^256 + x^10 + x^5 + x^2 + 1, a two-step Montgomery reduction for the AVANZI polynomial.
WGHASH blocks are bit-reversed inside each byte with `bytes.translate`. GCTR encrypts all
counter blocks in one `Rijndael256.encrypt_blocks` call. Tags are compared with `ct_eq`.

## Tests (`tests/test_wgcm.py`): all pass

| KAT file in `tests/kat/wgcm/` | Source | Vectors |
|---|---|---|
| `wgcm_model_vectors.txt` | the library's independent Python model, not NIST | 45 of 45 (15 per profile) |
| `nath_sarkar_hash_vectors.txt` | Nath and Sarkar, published Poly-256 / Polyval-256 vectors | 32 of 32 (16 DGGP, 16 AVANZI) |

Each AEAD vector is checked for encryption and decryption, and the WGHASH ones also
through the default entry points. The full set always runs. Also tested, as in the C
test: round trips for 13 lengths, 3 tag sizes and 3 profiles; rejection after a change of
ciphertext, AAD, tag, nonce or profile; equal tags across profiles for empty AAD and
plaintext (a documented property); parameter checks; the IV generators (layout, random
IVs through the `randombytes` hook, invocation limit).

Run time of the whole test file: about 1 second.

## Speed (one core, CPython 3.14, a loaded machine)

About 0.9 to 1.2 s per MiB for encryption, depending on the profile.

## Interface properties (audit 2026-12)
- **One-shot only.** There is no incremental interface: the whole message is passed in one call
  (in place is supported). Decryption needs the complete ciphertext because the tag is verified
  first.
- **The tag is verified before anything is decrypted.** On a mismatch no keystream is applied and
  `NcError` is raised; no plaintext is computed. (Earlier
  revisions decrypted first and wiped afterwards.)
- **Accepted sizes:** key 32 bytes, nonce exactly 24 bytes, tag 16, 24 or 32 bytes. Nothing else is
  accepted; there are no short tags and no hashed nonces.
- **Limits.** Per message: at most 2^64 - 2 blocks (enforced; the 64-bit counter cannot wrap).
  Per key: the stateless calls cannot count invocations, so the limit of 2^64 - 1 invocations and
  the uniqueness of nonces are enforced only when nonces come from the IV generator. A caller that
  supplies its own nonces is responsible for both. No per-key data limit has been set by NIST.
