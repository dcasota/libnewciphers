# accordion — HCTR2, CHCTR2 and an experimental wide HCTR2 (NIST SP 800-197A pre-draft context)

Target `nc_accordion`, header `include/nc_accordion.h`. Original libnewciphers C code. HCTR2 test vectors
come from google/hctr2 (MIT, see `LICENSE.google-hctr2`). Its Python reference is also used, unchanged, as a black box
in our vector generator.

**None of the functions here is a NIST accordion.** As of 2026-12, NIST has specified none of Acc128, Acc256 or
BBBAcc, and none of these names is used for anything in this library.

## Construction table

| API prefix | Construction | Security (proof) | Input caps (enforced) | Per-key data limit (caller) | Spec source | Vector source | NIST status |
|---|---|---|---|---|---|---|---|
| `nc_accordion_hctr2_aes{128,192,256}_*` | HCTR2, AES, POLYVAL | birthday bound: n/2 = 64 bits (HCTR2 paper security theorem) | 16 B ≤ len ≤ 2^45 B (2^48 bits); tweak ≤ 2^45 B | ≤ 2^48 bits (2^41 blocks) per key | ePrint 2021/1441; google/hctr2 | google/hctr2 official (700 vectors) | basis NIST names for Acc128 ("HCTR2, possibly with modifications"), **not** Acc128 |
| `nc_accordion_chctr2_aes{128,256}_*` | CHCTR2 = HCTR2_K2 ∘ HCTR2_K1, same tweak in both layers, key = K1‖K2 (32/64 B) | 2n/3 ≈ 85-bit mu-VIL-STPRP (Naito spec §1; Chen et al.) | 16 B ≤ len ≤ 2^61 B (2^64 bits); tweak ≤ 2^61 B | ≤ 2^64 bits (2^57 blocks) per key pair (the pre-draft BBBAcc target) | Naito, *CHCTR Family for BBBAcc*, Algorithm 2 (§4.1) | self-generated, non-NIST (54), cross-checked with hctr2-rs 0.9.2 | candidate *shape* for BBBAcc (proposed in a public comment), **not** BBBAcc |
| `nc_accordion_hctr2_r256_*` **EXPERIMENTAL** | HCTR2 generalised to n = 256: Rijndael-256 (32 B key), POLYVAL-256 | **no published proof**; heuristically birthday bound 2^128 blocks | 32 B ≤ len ≤ SIZE_MAX; tweak ≤ SIZE_MAX | ≤ 2^96 bits per key (NIST's Acc256 target; heuristic only) | **our own generalisation** (below) | self-generated, non-NIST (26) | experimental Acc256 candidate, **NOT NIST Acc256** (NIST has not specified Acc256) |

`NC_ACCORDION_HCTR2_R256_EXPERIMENTAL` is defined as 1 in the header.

## Sources
- NIST SP 800-197A pre-draft call (2025-06-06): https://csrc.nist.gov/pubs/sp/800/197/a/iprd. Acc128 is meant to
  limit data to 2^48 bits per key, BBBAcc to "at least 2^64 bits".
- NIST, *Pre-draft Public Comments on SP 800-197A*:
  https://csrc.nist.gov/files/pubs/sp/800/197/a/iprd/docs/pre-draft-sp800-197a-comments-received.pdf
  - comment 1 (UK NCSC) and comment 2 (NSA CCSS): "limit input lengths to ones which are secure". The maximal
    tweak/message sizes in HCTR2 §2.1 are "not consistent with the proof". This is the reason for the caps.
  - comment 6 (Y. Naito, Mitsubishi Electric), attachment *CHCTR Family for BBBAcc*: Algorithm 1 (HCTR2,
    HCTR2core, XCTR) and **Algorithm 2 (CHCTR2)**, implemented exactly. Algorithm 3 defines CHCTR2-1k, a
    single-key variant with L = 0 and H2 = E_K(bin(2)). It is fully specified but not implemented: it needs a
    modified HCTR2core, so no black-box HCTR2 reference could check it independently.
  - comment 7 (Ericsson): a GF(2^256) polynomial hash for Acc256 "would have to be defined". This confirms that
    no wide HCTR2 is specified anywhere.
- NIST IR 8552 (2025-04), §3.3/§3.4: tweaks up to ≥ 2^48 bits, messages up to ≥ 2^48 bits for Acc128. Our caps
  (2^48 bits each) meet that minimum and are no larger.
- Chen, Hiraga, Mouha, Naito, Sasaki, Sugawara, *Beyond-Birthday-Bound Security with HCTR2: Cascaded Construction
  and Tweak-Based Key Derivation*, ASIACRYPT 2025, LNCS 16245 pp. 3–34 (doi 10.1007/978-981-95-5018-0_1),
  ePrint 2026/085.
- HCTR2: Crowley, Huckleberry, Biggers, ePrint 2021/1441; reference + vectors https://github.com/google/hctr2
  at commit `0b0b5375b7aa866c6dfc55cd3f11bb07d2b7aa46`.

## Not implemented (and why)
- **HCTR2-TwKD.** Its CENC key derivation is defined in the ASIACRYPT/ePrint paper. The paper could not be read
  from this environment: eprint.iacr.org returned HTTP 403, and Springer is paywalled. The only accessible
  description is the secondary crate hctr2-rs. It encodes a 126-bit T0 with 2-bit domain prefixes, and its
  README says the paper defines the KDF only for AES-256 (its AES-128 version is the crate author's own). We
  could not check the exact prefix placement, bit order or the T0/T* split against the paper, so we did not
  implement it.
- **CACH / key commitment.** CHCTR2, like HCTR2 and every encode-then-encipher accordion, is **not
  key-committing**. Key-commitment attacks on encode-then-encipher CHCTR2 are published (ePrint 2026/2811, which
  proposes the CACH fix). CACH is not implemented because its primary specification was not reachable
  (ePrint returned 403). Do not use these modes where key commitment matters, for example AEAD with
  password-derived or attacker-influenced keys.
- **Acc128 / Acc256 / BBBAcc**: not specified by NIST.

## Input caps and data limits
- **Per-mode caps** (message and tweak each; error beyond them). Rule: per-message cap = per-key data limit of the
  mode = NIST's minimum requirement for the corresponding accordion (SP 800-197A pre-draft / IR 8552, quoted in
  the pre-draft comments: "required message lengths of 2^64 and 2^96"):

  | Mode | Cap | Macro | Reason |
  |---|---|---|---|
  | HCTR2-AES | 2^48 bits (2^45 B) | `NC_ACCORDION_HCTR2_MAXBYTES` | Acc128 target; birthday-bound proof; NCSC/NSA: cap to proven lengths. ε-AXU hash ε ≈ ℓ/2^128 → per-pair collision ≤ ≈ 2^-86 |
  | CHCTR2-AES | 2^64 bits (2^61 B) | `NC_ACCORDION_CHCTR2_MAXBYTES` | BBBAcc target; 2n/3-bit mu-VIL-STPRP bound (Naito). Both inner HCTR2 layers run under this cap |
  | HCTR2-R256 | size_t only | `NC_ACCORDION_HCTR2_R256_MAXBYTES` | NIST asks ≥ 2^96 bits for Acc256, beyond any 64-bit address space. Experimental: no proof |

  Caps can only be **lowered** at compile time (`-DNC_ACCORDION_HCTR2_MAX_BITS_LOG2=n`, `..._CHCTR2_...`,
  `..._HCTR2_R256_...`); larger values are rejected by `#error`. `test_accordion_caps` builds a copy of the
  library with lowered caps and checks the exact boundaries, including that CHCTR2 accepts inputs above the HCTR2
  cap.
- Tweak-length encoding: `bin_n(2|T|+2/3)` is written as a full 128-bit little-endian integer, so tweaks up to
  the size_t limit are encoded correctly (a 64-bit field would overflow above 2^60 bytes).
- Per-key total data (not enforceable in a stateless API, the caller must re-key): HCTR2 ≤ 2^48 bits; CHCTR2 ≤
  2^64 bits per (K1, K2). Naito states a 2n/3-bit bound, which a cubic bound σ³/2^2n would put at ≈ 2^-85 for
  2^57 blocks. The paper's exact length dependence could not be checked (paper not reachable), so treat this
  figure as conservative guidance, not a proof result.
- CHCTR2 requires K1 and K2 to be independent uniformly random keys. K1 = K2 is not rejected, but it voids the
  BBB claim.

## Experimental HCTR2-R256: every choice is ours
We found no primary source that defines a wide HCTR2. We checked SP 800-197A pre-draft + comments, IR 8552,
IR 8537, the HCTR2 paper and Naito's CHCTR spec. Choices:
1. Block cipher: Rijndael-256 (Nb = 8, Nk = 8, Nr = 14), 32-byte key only, as the pre-draft suggests for Acc256.
2. Hash: POLYVAL-256 = POLYVAL (RFC 8452) with n = 256. Field GF(2^256) mod x^256 + x^10 + x^5 + x^2 + 1, which is
   the same polynomial as our wGCM default and the Degabriele/Gilcher/Govinden/Paterson NIST comment. Little-endian
   POLYVAL bit order (byte 0 bit 0 = x^0). dot(a, b) = a·b·x^-256. S_0 = 0, S_j = dot(S_{j-1} ⊕ X_j, H).
3. Hash key h = E_K(bin_256(0)), mask L = E_K(bin_256(1)) (32-byte little-endian integers).
4. Hash input: bin_256(2·|T|_bits + 2, +1 if 32 ∤ |N|) ‖ pad_256(T) ‖ (N if 32 | |N| else pad_256(N ‖ 0x01)). This is
   HCTR2's encoding with the block size replaced by 32 bytes.
5. XCTR with 32-byte blocks and 32-byte little-endian counters S ⊕ bin_256(i), i = 1, 2, …
6. Minimum message 32 bytes. Caps as above. Security note: the birthday bound moves to ~2^128 blocks, but **no
   security proof for this wide variant has been published**.

## Implementation notes
- One block-size-generic HCTR2 core (B = 16 or 32). Rijndael from the shared constant-time bitsliced core
  (`src/rijndael256/rijndael_ct_impl.h`, all-static). The GF(2^128)/GF(2^256) multiply is a masked shift-and-add
  (no tables, no secret branches, no PCLMUL).
- CHCTR2 is the literal cascade (two HCTR2 calls). It does not use the merged middle hash (H1 ⊕ H2), which is
  an optional optimisation in the spec.
- Secret buffers are wiped with `nc_memzero()`. In-place (out == in) is supported. Partial overlap is not.
  The only public symbols are `nc_accordion_*`.

## Test vectors
- `tests/kat/accordion/hctr2_aes{128,192,256}.txt`: official google/hctr2 vectors (`tools/conv_hctr2.py`).
- `chctr2_aes{128,256}.txt`, `hctr2_r256.txt`: **self-generated, non-NIST**, by `tools/accordion_model.py`
  (`python -I`, no arguments). The generator runs google/hctr2's Python HCTR2 class as a black box with raw block
  ciphers plugged in: AES = `tools/aes_fips197.py`, an independent pure-Python FIPS 197 implementation self-tested
  on Appendix C.1–C.3; Rijndael-256 = Bram Cohen's `rijndael.py` (`src/rijndael256/tools`). POLYVAL-256 is built
  from google's generic GF class. Before generating anything, the model reproduces all 700 google vectors.
  CHCTR2 vectors were cross-checked independently with the Rust crate hctr2-rs 0.9.2 (jedisct1, MIT/Apache):
  54/54 match. hctr2-rs uses an optimised merged-hash implementation, a different code path from ours.

## Tests (`tests/test_accordion.c`) — all pass
1. KATs above: encrypt, decrypt, and in-place encrypt and decrypt.
2. Round trip, 60 cases per variant: lengths B, B+1, 2B−1, 2B, 2B+1, 4096 + random B..4096, tweaks 0..64 bytes.
3. Diffusion: flipping one plaintext bit (first block, last byte or random) or one tweak bit changes every 16-byte
   chunk of the ciphertext.
4. CHCTR2 = HCTR2_K2 ∘ HCTR2_K1 against the library's own HCTR2.
5. Rejections: len < B, NULL key/tweak, len / tweaklen > the mode's cap (HCTR2, CHCTR2).
6. `test_accordion_caps`: exact cap boundaries with lowered compile-time caps.

Constant time: `tests/ct/ct_check.c` targets `hctr2_aes256`, `chctr2_aes128`, `chctr2_aes256`, `hctr2_r256`
(secret key + plaintext under Valgrind memcheck): 0 errors.

## Interface properties (audit 2026-12)
- **One-shot only, by construction.** HCTR2 is a two-pass wide-block mode: every output byte
  depends on every input byte, so there is no incremental interface and the whole message must be
  in memory. In place is supported.
- **Where the input caps come from.** They are not buffer sizes or 32-bit lengths: the code handles
  any `size_t` length (128-bit tweak-length encoding, `size_t` block counter), and HCTR2 over
  Rijndael-256 is capped by `size_t` only. The HCTR2 (2^48 bits) and CHCTR2 (2^64 bits) caps are a
  deliberate policy: the data volume NIST names for Acc128 and BBBAcc, which is also what the
  security proofs cover. The HCTR2 paper itself allows longer inputs, so the HCTR2 cap rejects
  inputs above 2^45 bytes (32 TiB in one call) that the paper would accept. Such a call cannot
  occur on current hardware.
- **Third-party vectors for CHCTR2.** `tests/kat/accordion/chctr2_aes{128,256}_hctr2rs.txt` hold the
  three known answers published in jedisct1/rust-hctr2 (`src/chctr2.rs`), copied unchanged.
