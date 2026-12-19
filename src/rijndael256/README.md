# rijndael256 — Rijndael-256 (256-bit block AES variant)

Target `nc_rijndael256`, header `include/nc_rijndael256.h`. Original libnewciphers code (no upstream source vendored).

## Basis (NIST documents)
- NIST SP 800-197 (pre-draft) — *"PRE-DRAFT Call for Comments: NIST Proposes to Standardize a Wider Variant of AES"*,
  2024-12-23, comments closed 2025-06-25: https://csrc.nist.gov/pubs/sp/800/197/iprd
  (news: https://csrc.nist.gov/news/2024/nist-proposes-to-standardize-wider-variant-of-aes).
  Proposes "Rijndael with 256-bit blocks (i.e., Rijndael-256)" with a **single key size of 256 bits**.
- NIST talk "Advances in NIST Symmetric-Key Standards: Ascon, Accordion, and Wide-AES" (M. Sönmez Turan, MPTS 2026,
  2026-01-28): "NIST plans to develop a revision of FIPS 197 to include Rijndael-256 … Rijndael with a 256-bit block
  size and fixed 256-bit key; same design family and round structure as AES."
  https://csrc.nist.gov/presentations/2026/mpts2026-3a1
- As of 2026-12 no SP 800-197 / FIPS 197 revision draft text and no NIST test vectors were found. The algorithm is
  therefore taken from the Rijndael AES proposal (Daemen & Rijmen, document version 2, 1999-03-09),
  https://csrc.nist.gov/csrc/media/projects/cryptographic-standards-and-guidelines/documents/aes-development/rijndael-ammended.pdf

## Parameters
Nb = 8 (256-bit block), Nk = 8 (256-bit key, the only size NIST allows; 16/24-byte keys are rejected),
Nr = max(Nb, Nk) + 6 = 14, ShiftRow offsets (C1, C2, C3) = (1, 3, 4) (Table 2 of the proposal), standard Rijndael key
expansion (SubWord on i mod Nk = 4 because Nk = 8) producing Nb·(Nr+1) = 120 words.

## Implementation
`rijndael_ct_impl.h`: header-only, all-`static` generic Rijndael core (Nb ∈ {4, 8}, Nk ∈ {4, 6, 8}), also used by
`nc_accordion` (AES) — it defines no symbols. Constant time: SubBytes is bitsliced (32 lanes per uint32_t bit-plane),
GF(2^8) inversion as x^254 (13 bitsliced multiplies) + affine map; inverse S-box = inverse affine + x^254;
xtime/MixColumns without tables or branches. Performance is secondary (~µs per block).

## Tests / KAT status (`tests/test_rijndael256.c`, `ctest -R rijndael256`) — all pass
1. Published vector Nb=8/Nk=8 from Brian Gladman's Rijndael vector set as carried in Bouncy Castle `RijndaelTest`
   (#21: key 2b7e…0cfe, PT 3243…e6c8 → CT a494…4e7a).
2. `tests/kat/rijndael256/ecb_vk.txt` (256), `ecb_vt.txt` (256), `ecb_tbl.txt` (64 SHA-256-derived inputs): AES-submission
   KAT layout for BLOCKSIZE=256/KEYSIZE=256. The original submission KAT files only cover 128-bit blocks, so these were
   **generated with an independent implementation** — Bram Cohen's public-domain `rijndael.py` (port of the designers'
   Java reference; PyPI `rijndael` 0.1.1), mechanically ported to Python 3 (`tools/cohen_rijndael.py`), which itself
   reproduces the Gladman vector and FIPS-197 AES-128. Regenerate (writes `tests/kat/rijndael256/`): `python -I src/rijndael256/tools/gen_r256_kat.py`.
3. 1000-fold iterated encryption chain (value from the same model), 200 random round trips, in-place, key-size rejection.

## Interface properties (audit 2026-12)
- Single-block interface only (`nc_rijndael256_encrypt_block` / `_decrypt_block`). A block cipher on
  its own is not an encryption scheme: use it through `nc_wgcm` or `nc_accordion`.
- Key sizes: 32 bytes only, as in NIST's proposal. The shared core could run Nb = 8 with 16- or
  24-byte keys, and published vectors exist for those sizes (Bouncy Castle `RijndaelTest` #17 and
  #19), but the public API rejects them on purpose.
- Constant time: encryption, decryption and the key schedule all use the same bitsliced S-box
  (no tables). The expanded key is wiped by `nc_rijndael256_clear()`; all temporaries that hold
  state or key material (including the bit planes inside the S-box and the ShiftRows copy) are
  wiped before each function returns.
- Published vectors: a search in 2026-12 found exactly one published vector for the 256-bit block
  with a 256-bit key (Gladman / Bouncy Castle #21, used in the tests). No NIST vectors exist yet.
