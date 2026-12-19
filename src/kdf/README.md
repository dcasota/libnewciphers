# nc_kdf: HMAC and HKDF

Public API in `include/nc_kdf.h`, implementation in `nc_kdf.c` on top of `nc_hash`
(`src/hash`). Own code, nothing vendored.

## What is implemented

| Standard | Functions |
|---|---|
| HMAC: FIPS 198-1 (July 2008), RFC 2104 | `nc_kdf_hmac`, `nc_kdf_hmac_verify`; incremental `nc_kdf_hmac_init`, `_update`, `_final`, `_final_verify`, `_copy`, `_clear` |
| HKDF: RFC 5869 (May 2010) | `nc_kdf_hkdf_extract`, `nc_kdf_hkdf_expand`, `nc_kdf_hkdf` |

The hash is selected with an `nc_hash_id`. Every fixed-length hash of `nc_hash` is accepted:
SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/256, SHA3-224, SHA3-256, SHA3-384, SHA3-512. For
SHA-3 the HMAC block length is the sponge rate (144, 136, 104, 72 bytes), as FIPS 202
section 7 prescribes. SHAKE128/256 and unknown identifiers are refused.

Naming: the conventions of this library require every exported symbol of `libnc_kdf.a` to
start with `nc_kdf_`, so the constant-time tag check is `nc_kdf_hmac_verify` (not
`nc_hmac_verify`).

## Rules the code enforces

- **Tag verification** only through `nc_kdf_hmac_verify` / `nc_kdf_hmac_final_verify`, which
  compare without an early exit. Accepted tag lengths: from `min(L/2, 16)` bytes to the full
  length `L`, that is at least 128 bits, or 112 bits for the two 224-bit hashes. This admits
  the truncations that occur in RFC 4231, the CAVP file and Wycheproof, and refuses shorter
  ones.
- **HKDF output length**: at most 255 x HashLen bytes (RFC 5869 section 2.3); a longer request
  is an error and nothing is written.
- **HKDF-Expand PRK**: at least HashLen bytes (RFC 5869 section 2.3); shorter is an error.
- **Salt**: zero length means "not provided" and is replaced by HashLen zero bytes (RFC 5869
  section 2.2). **Info**: zero length is the empty string (section 2.3).

## Rules left to the caller

- HMAC key length: any length is accepted, including 0. The strength is at most 8 x keylen
  bits; SP 800-131A requires at least 112 bits. Keys longer than the block length are hashed
  first and bring no extra strength beyond the digest length.
- Use one tag length per key; the functions are stateless and cannot check that.
- HKDF does not stretch weak secrets: the input keying material needs enough entropy
  (RFC 5869 section 4). HKDF is not a password hash.
- `info` should bind the output to its purpose and context (RFC 5869 section 3.2); callers
  that derive several keys from one PRK must use different `info` values.

## Relation to NIST SP 800-56C Rev. 2 (August 2020)

SP 800-56C Rev. 2 section 5 specifies two-step key derivation (randomness extraction, then key
expansion) and names RFC 5869 as a version of that procedure with HMAC in both steps
(section 5.1). Points where it constrains the use of HKDF:

- The extraction key is the salt, the shared secret Z is the message: `HMAC-hash(salt, Z)`.
  That is `nc_kdf_hkdf_extract(id, prk, salt, saltlen, Z, Zlen)`.
- Default salt: SP 800-56C asks for an all-zero string of one hash *input block*, RFC 5869 for
  HashLen zero bytes. Both give the same HMAC key, because HMAC pads a short key with zero
  bytes to the block length; the outputs are identical.
- Approved hashes for HMAC there are those of FIPS 180 and FIPS 202; all nine offered here are
  in that set. Which one a protocol may use, and the security strength it supports, follows
  from the tables in sections 4.2 and 5.2 of that document and is the protocol's decision.
- The extracted key-derivation key must not be output or reused for another purpose:
  `nc_kdf_hkdf` wipes it; a caller of `nc_kdf_hkdf_extract` owns the PRK and must wipe it.

This library does not claim validation against SP 800-56C; it implements RFC 5869.

## Not implemented

HMAC-SHA-1 and HKDF-SHA-1, HMAC over SHA-512/224, KMAC (SP 800-185), the one-step KDF of
SP 800-56C section 4, the counter and double-pipeline modes of SP 800-108, PBKDF2, an
incremental HKDF (for input keying material that comes in pieces, extract is
`nc_kdf_hmac_init(salt)`, `nc_kdf_hmac_update`\*, `nc_kdf_hmac_final`, with HashLen zero bytes
as the key when there is no salt).

## Constant time and wiping

Secret: the HMAC key; for HKDF the input keying material, the PRK and the output. Public: all
lengths, the hash identifier, and for HKDF salt and info (the code does not branch on their
contents either, so a secret salt, as in HPKE or TLS 1.3, is handled in constant time too).

- No branch or table index depends on key, message or tag bytes. The decision "hash the key
  first" depends on the key *length*.
- Tag comparison ORs the XOR of all bytes and returns the verdict without a branch. The
  verdict (the return value) is public by nature.
- The key block K0, the ipad/opad blocks, the inner digest, the HKDF block T(i) and all
  contexts are wiped with `nc_memzero`. `final` and `final_verify` wipe the context also when
  they fail. A failing HKDF call wipes whatever it had written.

`tests/ct/ct_check.c` has the targets `kdf_hmac` (secret key of seven lengths including the
hashed-key path, secret message, right and wrong tags; only the verdict is declassified, in the
harness) and `kdf_hkdf` (secret IKM / PRK / salt). `tests/ct/dudect.c` has `kdf_hmac_sha256`,
`kdf_hmac_sha3_256`, `kdf_hmac_verify` and `kdf_hkdf_sha256`.

The two `ct_check` targets were run on 2026-12-19 under Valgrind 3.20 on Linux (library built
with `-O2 -g` and `NC_CT_TESTING`, normal mode): 0 contexts in `kdf_hmac` and in `kdf_hkdf`,
with GCC 12.5 and with clang 22.1. Strict and audit modes were not run. **The four dudect
targets have not been run.**

## Tests

`tests/test_kdf.c`, vectors in `tests/kat/kdf/` (sources in the README there):

- RFC 4231 test cases 1-7 for four hashes; NIST CAVP `HMAC.rsp` (1275 vectors); each vector
  one-shot, incremental, through both verify functions, and with one tag bit flipped.
- RFC 5869 test cases 1-3 (PRK and OKM, each step and the combined call).
- Wycheproof HMAC files for all nine hashes and HKDF files for SHA-256/384/512: every valid
  case must give the stated result, every invalid case must be refused (and an invalid HKDF
  call must leave the output buffer untouched).
- Key and message lengths around the block length; long key equals hashed key; every tag bit,
  every key byte and every message byte flipped; every tag length from 0 to L + 2.
- HKDF: all output lengths up to 3 x HashLen + 1, the maximum 255 x HashLen, one more
  (refused, nothing written), zero-length output, salt, info and IKM, short PRK.
- Context copy and wiping, in-place use, NULL arguments, XOF and unknown identifiers.

Tool: `tools/rfc_vectors.py` extracts the RFC vectors from the RFC text.
