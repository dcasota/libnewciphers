# nc_hpke - Hybrid Public Key Encryption

Public header: `include/nc_hpke.h`. Own code (`nc_hpke.c`), built on the public interfaces of
`nc_hash`, `nc_kdf`, `nc_aead`, `nc_x25519`, `nc_ecdh` and `nc_mlkem`. No heap, no global state.

HPKE encrypts to a public key: a KEM produces a shared secret and an encapsulated key `enc`, a
KDF turns the secret into an AEAD key, a base nonce and an exporter secret, and the AEAD
encrypts any number of messages under a counter nonce.

## What is implemented

### 1. RFC 9180 (February 2022) - stable

| Part of RFC 9180 | Status |
|---|---|
| Section 4: LabeledExtract / LabeledExpand, DHKEM (Encap, Decap, AuthEncap, AuthDecap) | implemented |
| Section 5.1: key schedule, VerifyPSKInputs, modes Base, PSK, Auth, AuthPSK | implemented (Auth / AuthPSK for the three DHKEMs) |
| Section 5.2: context, nonce = base_nonce XOR seq, sequence-number overflow | implemented; 64-bit sequence number (allowed by the RFC), error at 2^64 - 1 |
| Section 5.3: secret export, export-only AEAD 0xFFFF | implemented |
| Section 6.1: single-shot Seal / Open, four modes | implemented |
| Section 6.2: single-shot export (SendExport / ReceiveExport) | not a function of its own: `setup_*` followed by `context_export` |
| Section 7.1: GenerateKeyPair, DeriveKeyPair (rejection sampling with counter; the bit mask is 0xFF for P-256 and P-384), Serialize / Deserialize, input validation of 7.1.4 | implemented |
| Section 7.2.1: input length limits | checked for HKDF-SHA256 (2^61 - x); the SHA-384/512 limits exceed any `size_t`; the RECOMMENDED 64 bytes are not imposed (see "Limits") |
| DHKEM(P-256, HKDF-SHA256) 0x0010, DHKEM(P-384, HKDF-SHA384) 0x0011, DHKEM(X25519, HKDF-SHA256) 0x0020 | implemented |
| DHKEM(P-521, HKDF-SHA512) 0x0012 | **not implemented** (the library has no P-521: no post-quantum hybrid uses it) |
| DHKEM(X448, HKDF-SHA512) 0x0021 | **not implemented** (the library has no X448) |

**Scope:** this is RFC 9180 with three of its five KEMs. A suite with KEM 0x0012 or 0x0021 is
refused everywhere: `nc_hpke_suite_is_supported` returns 0, the size lookups return 0, every
other function returns `NC_HPKE_ERR_UNSUPPORTED`. A peer that insists on DHKEM(P-521) or
DHKEM(X448) cannot be reached with this library. The P-256, P-384 and X25519 DHKEMs are here
for interoperability with RFC 9180 peers and because the same groups are the classical halves
of the hybrid KEMs below; no default of the library uses a DHKEM alone.

One deliberate deviation in wording: RFC 9180 section 7.1.2 says an X25519 private key is
serialised clamped. This library stores the 32 bytes as derived and clamps inside every scalar
multiplication, like the RFC's own test vectors (`skRm`, `skEm` are unclamped there). Both
byte strings denote the same key.

### 2. Post-quantum HPKE - PROVISIONAL

Follows **draft-ietf-hpke-pq-05** (6 July 2026; an active Internet-Draft of the IETF HPKE working
group, not an RFC as of 2026-12-19, checked on the datatracker) and the documents it builds on:

| Document | Used for | Status on 2026-12-19 |
|---|---|---|
| draft-ietf-hpke-pq-05 | ML-KEM and hybrid KEMs as HPKE KEMs, their DeriveKeyPair, the one-stage KDFs, code points | Internet-Draft |
| draft-ietf-hpke-hpke-05 (26 September 2026) | one-stage KDF: `LabeledDerive`, `CombineSecrets_OneStage`, `Export_OneStage`, 65535-byte limits. The pq draft cites -03; the sections used are the same in -03, -05 and -06 (18 November 2026, the newest) | Internet-Draft |
| draft-irtf-cfrg-hybrid-kems-12 | the "CG" hybrid framework (C2PRI combiner with a nominal group), deterministic encapsulation | Internet-Draft |
| draft-irtf-cfrg-concrete-hybrid-kems-04 | MLKEM768-P256, MLKEM768-X25519, MLKEM1024-P384: groups, RandomScalar, labels, sizes | Internet-Draft |
| RFC 9861 (October 2025) | TurboSHAKE128 / TurboSHAKE256 | RFC |

Everything in this part may change before publication: names, code points, labels, encodings.
Data encrypted with it may not be readable by a later version of this library. Do not use it
for data that must stay readable unless you also keep this version of the code.

- **ML-KEM-512 / 768 / 1024** (0x0040 - 0x0042; the draft keeps the code points already in the
  IANA registry and only updates the reference). Private key = the 64-byte seed `d || z`; the
  FIPS 203 decapsulation key is re-expanded for every decapsulation. Shared secret = the ML-KEM
  shared secret. `DeriveKeyPair(ikm)`: seed = SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", 64).
- **Hybrid KEMs** MLKEM768-P256 (0x0050), MLKEM1024-P384 (0x0051), MLKEM768-X25519 (0x647a).
  Private key = a 32-byte seed, expanded with SHAKE256 into the ML-KEM seed and the seed of the
  group scalar; `ek = ek_PQ || ek_T`, `enc = ct_PQ || ct_T`,
  `shared_secret = SHA3-256(ss_PQ || ss_T || ct_T || ek_T || label)`.
- **MLKEM768-X25519 and X-Wing.** The concrete-hybrid-kems draft states that MLKEM768-X25519 is
  identical to X-Wing (draft-connolly-cfrg-xwing-kem), and it is: the tests compare key
  generation, encapsulation and decapsulation of KEM 0x647a with `nc_hybrid_xwing_*` for the
  same seeds, in all three languages. **One difference:** the HPKE `DeriveKeyPair`. The X-Wing
  draft (-11, section 5.6) takes `seed = SHAKE256(ikm, 32)`; draft-ietf-hpke-pq-05 section 4
  takes `seed = SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", 32)`. `nc_hpke_derive_key_pair`
  follows the HPKE draft (its test vectors confirm it); `nc_hybrid_xwing_derive_keypair` follows
  the X-Wing draft. The same `ikm` therefore gives different keys through the two functions.
  `nc_hpke` does not call `nc_hybrid`: the three hybrid KEMs share one implementation of the CG
  framework (two of them do not exist in `nc_hybrid`), and `nc_hybrid` is linked into the test
  only.
- **One-stage KDFs** SHAKE128 (0x0010), SHAKE256 (0x0011), TurboSHAKE128 (0x0012),
  TurboSHAKE256 (0x0013), usable with every KEM. A DHKEM keeps its own HKDF internally.
  TurboSHAKE needs Keccak-p[1600, 12 rounds], which `nc_hash` does not have; it is implemented
  in `nc_hpke.c` and reachable as `nc_hpke_kdf_derive`.
- **No Auth modes** for the ML-KEM and hybrid KEMs (they have no authenticated encapsulation):
  `NC_HPKE_ERR_UNSUPPORTED`. The revised HPKE base draft removes the Auth modes altogether;
  here they remain for the three DHKEMs as RFC 9180 defines them. Auth / AuthPSK with a DHKEM
  *and* a one-stage KDF is accepted, but is specified by no document beyond the generic key
  schedule and covered by no test vector.

## Suites

Any KEM can be combined with any KDF and any AEAD.

| KEM | Code point | Nsecret | Nenc | Npk | Nsk | Auth | Status |
|---|---|---|---|---|---|---|---|
| DHKEM(P-256, HKDF-SHA256) | 0x0010 | 32 | 65 | 65 | 32 | yes | RFC 9180 |
| DHKEM(P-384, HKDF-SHA384) | 0x0011 | 48 | 97 | 97 | 48 | yes | RFC 9180 |
| DHKEM(X25519, HKDF-SHA256) | 0x0020 | 32 | 32 | 32 | 32 | yes | RFC 9180 |
| ML-KEM-512 | 0x0040 | 32 | 768 | 800 | 64 | no | PROVISIONAL |
| ML-KEM-768 | 0x0041 | 32 | 1088 | 1184 | 64 | no | PROVISIONAL |
| ML-KEM-1024 | 0x0042 | 32 | 1568 | 1568 | 64 | no | PROVISIONAL |
| MLKEM768-P256 | 0x0050 | 32 | 1153 | 1249 | 32 | no | PROVISIONAL |
| MLKEM1024-P384 | 0x0051 | 32 | 1665 | 1665 | 32 | no | PROVISIONAL |
| MLKEM768-X25519 (X-Wing) | 0x647a | 32 | 1120 | 1216 | 32 | no | PROVISIONAL |

Largest values: `NC_HPKE_MAX_NSECRET` 48, `NC_HPKE_MAX_NENC` 1665, `NC_HPKE_MAX_NPK` 1665,
`NC_HPKE_MAX_NSK` 64.

| KDF | Code point | Nh | Kind | Status |
|---|---|---|---|---|
| HKDF-SHA256 | 0x0001 | 32 | two-stage | RFC 9180 |
| HKDF-SHA384 | 0x0002 | 48 | two-stage | RFC 9180 |
| HKDF-SHA512 | 0x0003 | 64 | two-stage | RFC 9180 |
| SHAKE128 | 0x0010 | 32 | one-stage | PROVISIONAL |
| SHAKE256 | 0x0011 | 64 | one-stage | PROVISIONAL |
| TurboSHAKE128 | 0x0012 | 32 | one-stage | PROVISIONAL |
| TurboSHAKE256 | 0x0013 | 64 | one-stage | PROVISIONAL |

| AEAD | Code point | Nk | Nn | Nt |
|---|---|---|---|---|
| AES-128-GCM | 0x0001 | 16 | 12 | 16 |
| AES-256-GCM | 0x0002 | 32 | 12 | 16 |
| ChaCha20Poly1305 | 0x0003 | 32 | 12 | 16 |
| Export-only | 0xFFFF | - | - | - |

Sender and recipient must agree on the suite out of band; HPKE has no negotiation, and a
message carries no suite identifier (RFC 9180 section 10 leaves the message format to the
application).

## Which suite to choose

- **First choice: `MLKEM1024-P384 + HKDF-SHA384 + AES-256-GCM`** (KEM 0x0051, KDF 0x0002,
  AEAD 0x0002). It is the highest security category among the suites: ML-KEM-1024 together
  with P-384, a 384-bit KDF and a 256-bit AEAD, and as a hybrid it stays secure if either
  ML-KEM or the elliptic curve holds. It is the default suite of `nc_keys`
  (`NC_KEYS_SUITE_DEFAULT`). The price is size: `enc` and the public key have 1665 bytes
  each. Expect it to be slower than the X25519 hybrid; the speed of the HPKE suites was not
  measured (for the corresponding TLS groups see `integrations/rustls/README.md`).
- **Smaller and faster, still hybrid:** `MLKEM768-X25519 + HKDF-SHA384 + AES-256-GCM` (X-Wing;
  `enc` 1120 bytes, public key 1216 bytes) or the same with `ChaCha20Poly1305`, and
  `MLKEM768-P256` where a NIST curve is wanted. One category lower in the ML-KEM part
  (ML-KEM-768).
- **Pure post-quantum:** `ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM` relies on ML-KEM alone. It
  is the suite built only from algorithms of CNSA 2.0, see the last item.
- All of the above are PROVISIONAL (see above): fine for new systems that can re-encrypt, risky
  for archives. For data at rest that must stay readable for decades, HPKE is not the
  fail-safe tool; wrap the data key symmetrically with AES-256-KWP (`nc_aead`, `nc_keys`),
  which is a final standard and quantum-safe.
- **Interoperability today with RFC 9180 peers:** `DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 +
  AES-128-GCM` or `ChaCha20Poly1305` are the commonly deployed suites. They are not
  post-quantum, and they are for reaching such peers, not a recommendation.
- ML-KEM-512 is defined for completeness; the draft itself recommends ML-KEM-768 or -1024 or a
  hybrid.
- **CNSA 2.0:** no conformance is claimed. The NSA document on CNSA 2.0 ("Commercial National
  Security Algorithm Suite 2.0 and Quantum Computing Frequently Asked Questions",
  U/OO/6072712-26, PP-26-3194, October 2026, Ver. 2.2; how it was obtained is in the root
  README, section "Which cipher for which job") names, for general use, AES with 256-bit keys,
  ML-KEM-1024, ML-DSA-87 and SHA-384 or SHA-512. The suite built only from those is
  `ML-KEM-1024 (0x0042) + HKDF-SHA384 or HKDF-SHA512 + AES-256-GCM`. The document does not
  mention HPKE, so whether HPKE with a draft KEM binding is acceptable is not answered by it.
  On hybrids it says that NSA does not require them and that only a hybrid identified by NSA
  counts as compliant; it names none of the hybrid KEMs of this library. SHA-3 and SHAKE are
  not approved there as a general-purpose hash, and key derivation functions are to be built
  from the hashes or block ciphers of the suite, so the suites with HKDF-SHA256 and with the
  SHAKE or TurboSHAKE KDFs are outside it, as are ChaCha20-Poly1305, AES-128-GCM, ML-KEM-512,
  ML-KEM-768 and the DHKEMs. The suggestions above are this library's own and differ from
  CNSA 2.0 in these points.

## What HPKE does not provide (RFC 9180 section 9)

- **No sender authentication in Base mode.** Anyone who knows the public key can produce a
  valid message. PSK mode authenticates "someone who knows the PSK"; Auth mode (DHKEMs only)
  authenticates the holder of `skS`, except towards a recipient whose own private key leaked
  (key-compromise impersonation, section 9.1.1). For the post-quantum KEMs use PSK mode or sign.
- **No forward secrecy against compromise of the recipient key.** Whoever obtains `skR` later
  can decrypt every recorded message (section 9.7.4).
- **No replay protection.** A recorded `(enc, ciphertext)` decrypts again, and `enc` alone gives
  the same exported values again (sections 9.7.3, 5.3).
- **No hiding of the plaintext length.** Ciphertext = plaintext + 16 bytes. Pad before sealing
  if the length is sensitive (section 9.7.6).
- **No message ordering service.** Messages of one context must be opened in the order they
  were sealed; loss or reordering makes the following ones fail (section 9.7.1).
- **No metadata protection:** `enc`, lengths and the suite are visible (section 9.9).
- **A context is one direction only.** For replies derive keys with `context_export` (section 9.8).
- **Bad ephemeral randomness** exposes that message's key (section 9.7.5).

## Rules the library enforces

- `psk` and `psk_id` both present or both absent, and present exactly in the PSK / AuthPSK
  modes (VerifyPSKInputs). A PSK shorter than 32 bytes is refused (`NC_HPKE_MIN_PSKBYTES`): the
  RFC demands at least 32 bytes of entropy (sections 5.1.2, 9.5), which a shorter string cannot
  have. The library cannot measure entropy: **a password is not a PSK** - the PSK mode allows an
  offline dictionary attack on a guessable value. RFC 9180 section 9.5 adds that the PSK
  "SHOULD be of length Nh bytes or longer. Using a PSK longer than 32 bytes but shorter than Nh
  bytes is permitted." **Decision:** the minimum is 32 bytes for every KDF, not Nh. 32 bytes of
  entropy (256 bits) meet the security level of every suite here, and the RFC's own test vectors
  use 32-byte PSKs with HKDF-SHA512 (Nh = 64), which a minimum of Nh would refuse. Use Nh bytes
  (`nc_hpke_kdf_nh`) where you can.
- **`ikm` of DeriveKeyPair has at least Nsk bytes, for every KEM** (32 for P-256, X25519 and
  the hybrid KEMs, 48 for P-384, 64 for ML-KEM). RFC 9180 section 7.1.3 says: "For a given
  KEM, the ikm parameter given to DeriveKeyPair() SHOULD have length at least Nsk, and SHOULD
  have at least Nsk bytes of entropy." That is a recommendation; the library turns its length
  part into a rule, as a deliberate hardening choice (OpenSSL does the same for the DHKEMs).
  `nc_hpke_derive_key_pair` with a shorter `ikm` returns `NC_HPKE_ERR_FAIL`, because a short
  or empty `ikm` gives a key pair that anyone can compute. For the ML-KEM and hybrid KEMs
  no draft demands this: draft-ietf-hpke-pq-05 section 3 (ML-KEM) states no length, and its
  section 4 (hybrid KEMs) says "The input to this function SHOULD be at least 32 bytes
  long."; the vectors of RFC 9180 and of the draft all use exactly Nsk bytes. An input that
  another implementation accepts can therefore be refused here.
  For a DHKEM the same holds for `ikmE` of the deterministic setup and encapsulation
  (`nc_hpke_setup_sender_derand`, `nc_hpke_kem_encap_derand`): it is the `ikm` of the
  ephemeral key pair. For the other KEMs `ikmE` has exactly `nc_hpke_kem_nrandom(kem)` bytes.
  The entropy cannot be checked: `ikm` must come from a random bit generator or a key
  derivation, not from a password.
- `ikm` and `ikmE` of the DHKEMs with HKDF-SHA256 have at most 2^61 - 84 bytes (RFC 9180
  table 4), checked in the one function every DHKEM derivation goes through, before a byte is
  read. The ML-KEM and hybrid KEMs derive with SHAKE256 (draft-ietf-hpke-pq-05 sections 3
  and 4), which has no input limit. The other HKDF-SHA256 limits of table 4 (psk, psk_id, info,
  exporter_context) are checked before the input is read as well.
- One-stage KDFs: `psk`, `psk_id`, `info` at most 65535 bytes each, exported values at most
  65535 bytes. HKDF: exported values at most 255 * Nh bytes.
- Public keys are validated (section 7.1.4): P-256/384 points with full validation in
  `nc_ecdh` (format byte, range, curve equation; the result is never the point at infinity);
  X25519 results are checked for the all-zero value in the DHKEMs (not in MLKEM768-X25519,
  where X-Wing specifies the bare function and binds `ct_T` and `ek_T` in the combiner);
  ML-KEM encapsulation keys pass the FIPS 203 section 7.2 check. Wrong lengths of `enc`, keys
  and ciphertexts are errors.
- A sender context cannot open and a receiver context cannot seal.
- The sequence number advances only when a seal or open succeeds. A context therefore never
  uses a nonce twice, and a failed call does not use one up.
- **After a failed open** nothing is released, the plaintext buffer is zeroed, the sequence
  number is unchanged and the context stays usable: the next call expects the same message
  number. This follows the pseudocode of RFC 9180 section 5.2 (`IncrementSeq` only after a
  successful `Open`), and it means a forged or damaged message cannot desynchronise the stream.
  It also means the application decides when to give up; an attacker gets one forgery attempt
  per call, each bounded by the forgery probability of the AEAD (16-byte tag).
- On every failure all outputs are zeroed whose length the call can know (`enc` as soon as the
  KEM is known, `ct` of `nc_hpke_context_seal` unless `ptlen + 16` overflows a `size_t`); a
  context whose setup failed is wiped and refuses every call. `nc_hpke_context_clear` wipes a
  context. In Rust and Python the outputs are return values, so a failed call returns none.

## Limits (caller's responsibility)

- **Do not copy a sender context.** Two copies encrypt different messages with the same key
  and nonce. C cannot prevent a struct copy; the Rust type is not `Clone`, the Python class
  refuses `copy` and `pickle`.
- **Deterministic setup** (`nc_hpke_setup_sender_derand`, `nc_hpke_kem_encap_derand`) is for
  known-answer tests and callers with their own approved RBG. A repeated `ikmE` repeats the
  key and the nonces.
- **Do not reuse `ikm`.** RFC 9180 section 9.2.3: "An ikm input to DeriveKeyPair() (Section
  7.1.3) MUST NOT be reused elsewhere, in particular not with DeriveKeyPair() of a different
  KEM." Use an `ikm` for one key pair of one KEM only.
- **Put the message order into the associated data.** RFC 9180 section 9.7.1: "Whatever
  information is used to determine the ordering of HPKE-encrypted messages SHOULD be included
  in the associated data passed to ContextS.Seal() and ContextR.Open()." Pass the message
  number (or whatever orders the messages) as `aad`, on both sides.
- **64-byte inputs for interoperability.** RFC 9180 section 7.2.1: "The RECOMMENDED limit for
  these values is 64 bytes. This would enable interoperability with implementations that
  statically allocate memory for these inputs to avoid memory allocations." The library does
  not impose 64 bytes: it accepts every length up to the limits of table 4, so that it can talk
  to every peer that uses longer values. If you must interoperate with implementations that
  apply that limit, keep `psk`, `psk_id`, `info` and `exporter_context` within 64 bytes.
- **AEAD usage limits.** The context refuses only at 2^64 - 1 messages. The limits of the AEAD
  itself are lower: one AES-GCM message is at most 2^36 - 32 bytes, one ChaCha20-Poly1305
  message at most (2^32 - 1) * 64 bytes (enforced by `nc_aead`), and the security bounds of both
  degrade with the total amount of data and the number of forgery attempts under one key (see
  `src/aead/README.md`). Start a new context (a new encapsulation) long before such amounts.
- A single-shot `seal` uses one encapsulation per message; for many messages to one recipient
  use a context.
- An X-Wing / hybrid / ML-KEM decapsulation re-expands the private seed every time (one ML-KEM
  key generation per `setup_receiver`).
- Stack use: about 9 kB of own buffers in the hybrid decapsulation plus what `nc_mlkem` needs;
  the test runs every KEM on a 160 kB stack.

## Constant time

Secret: private keys, the encapsulation randomness, `ikm`, the PSK, Diffie-Hellman and KEM
shared secrets, `key`, `base_nonce`, `exporter_secret`, exported values, plaintexts. Public:
suite, mode, public keys, `enc`, `info`, `psk_id`, `aad`, `exporter_context`, ciphertexts, all
lengths, the sequence number, every return code.

`nc_hpke.c` contains no table lookups and no branches on secret data. All secret-dependent
computation is in the component libraries (their constant-time properties are described in
their READMEs); the Keccak-p permutation for TurboSHAKE is plain 64-bit XOR / AND / NOT /
rotate. The code branches on return codes of the component libraries, which are public
verdicts:

- "this Diffie-Hellman input is invalid" / "the X25519 result is all zero" (depends on the
  peer's public value);
- "this candidate scalar is out of range" in DeriveKeyPair and RandomScalar (rejection
  sampling; reveals only that a discarded candidate was rejected, probability about 2^-32 per
  candidate for P-256 and negligible for P-384);
- the accept / reject verdict of AEAD decryption (the tag is compared in constant time and
  checked before any plaintext is produced, inside `nc_aead`).

Every function wipes its secret temporaries (`nc_memzero`) on every path.

One `NC_CT_DECLASSIFY`, in `grp_dh` (`nc_hpke.c`): the return code of
`nc_x25519_shared_secret`, that is the verdict "the X25519 result is all zero" of the DHKEM.
`nc_x25519` computes that verdict from the secret product without a branch, so for the checker
the return code is secret until it is marked. It is public because it depends only on the
peer's public value being a low-order point, for every clamped scalar; the full argument is in
the comment at the site and in `docs/CT_DECLASSIFICATIONS.md`. The marking was added after the
Valgrind run below reported the branch (negative control: without it memcheck reports
`dhkem_encap`).

Targets in `tests/ct/ct_check.c` (Valgrind): `hpke_x25519`, `hpke_p256`, `hpke_mlkem_768`,
`hpke_xwing` - key generation, sender setup + seal and receiver setup + open (accepted and
rejected), export, PSK mode, AuthPSK for the DHKEMs, both KDF kinds. Run on 2026-12-19 under
Valgrind 3.20 on Linux (library built with `-O2 -g` and `NC_CT_TESTING`, normal mode): 0
contexts in each of the four targets, with GCC 12.5 and with clang 22.1. Strict and audit modes
were not run. `ct_check.c` has a fifth target, `hpke_mlkem1024_p384`, added later (see
`docs/CT_EVIDENCE.md`); DHKEM(P-384), ML-KEM-512, ML-KEM-1024 and MLKEM768-P256 have no target
of their own.

Targets in `tests/ct/dudect.c`: `hpke_x25519_open`, `hpke_mlkem_768_open` (fixed against random
recipient key). **dudect has not been run** on them. The Rust and Python ports have not been
measured at all; pure Python is not constant time.

## Tests

`tests/test_hpke.c`, vectors in `tests/kat/hpke/` (sources, commits and trimming rule in the
README there):

- the official RFC 9180 vectors of the KEMs 0x0010 and 0x0020: 64 suite/mode combinations,
  every intermediate value (DeriveKeyPair of all keys, enc, shared_secret,
  key_schedule_context, secret, key, base_nonce, exporter_secret), 288 ciphertexts on both
  sides, 192 exported values (the vectors of DHKEM(P-521) and DHKEM(X448) are not used);
- the 12 vectors of draft-ietf-hpke-pq-05 that do not need X448: every KEM and every KDF of
  the provisional part at least once; 120 ciphertexts, 60 exported values;
- the 19 TurboSHAKE vectors of RFC 9861 with D = 0x1F;
- the twelve HPKE files of Project Wycheproof (commit `cb2308fa`, 367 tests, base mode with
  DHKEM(X25519) and ML-KEM-512/768/1024): encapsulation-key validation (low-order and
  non-canonical X25519 keys, ML-KEM keys failing the modulus check, wrong lengths), Open of
  valid and modified ciphertexts (implicit rejection, `Strcmp`, wrong info / aad, trailing
  zero bytes, a KEM KDF that differs from the HPKE KDF), and message sequences with replay,
  reordering, retry after a failed Open and a 257-message run; all tests run in C, Rust and
  Python, none is not applicable (`tests/kat/hpke/README.md`);
- KEM 0x647a against `nc_hybrid_xwing_*`;
- round trips of all 672 valid KEM x KDF x AEAD x mode combinations (single-shot, in place,
  context, export), refusal of the 336 Auth combinations of KEMs without Auth;
- tampering with every byte of ciphertext and tag, `aad`, `info`, `enc`; wrong key, wrong mode,
  wrong PSK / psk_id / sender key; cross-suite confusion (other KDF, other AEAD, other KEM);
- PSK rules in every mode, length limits, NULL arguments, wrong lengths, invalid keys (points
  off the curve, compressed form, coordinates out of range, scalars 0 and >= n, X25519
  low-order points, ML-KEM keys failing the modulus check), roles, failed open, replay and
  skipped message inside a context, the sequence-number limit, wiping, RNG use (one draw) and
  RNG failure, a run on a small stack;
- the length of `ikm`: 0, 1 and Nsk - 1 bytes refused and Nsk, Nsk + 1, 2 Nsk + 1 accepted by
  DeriveKeyPair of every KEM, and for each DHKEM also by Encap, AuthEncap and the
  deterministic setup; only Nrandom bytes of `ikmE` for the other KEMs; twelve derived keys
  that the C, Rust and Python tests share, so that the three agree;
- an empty plaintext, with and without `aad`, for every KEM and AEAD in the Base and PSK
  modes, single-shot and in a context: the ciphertext is the 16-byte tag, it opens, and
  another `aad`, a modified tag and a truncated tag are refused.

What no independent vector confirms is listed in `tests/kat/hpke/README.md` (in short: P-384
and HKDF-SHA384 only through the draft vectors; no DHKEM with HKDF-SHA512 inside, since
DHKEM(P-521) is gone; the one-stage PSK path; Auth with a one-stage
KDF).
