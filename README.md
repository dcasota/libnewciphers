# libnewciphers

**The newest NIST cryptography in one portable C library, with Python and Rust ports.**

libnewciphers collects the post-quantum and symmetric schemes that NIST has standardised
recently or is still evaluating, and puts them behind one small, uniform C API. Every scheme
is a separate static library, and all of them can be linked into the same program.

Around them it provides what a deployment needs to use them: the classical primitives (SHA-2,
SHA-3, HMAC, HKDF, AES-GCM, ChaCha20-Poly1305, AES key wrap, and X25519 and ECDH on P-256 and
P-384 as the classical halves of the hybrids),
hybrid key establishment (X-Wing and the hybrid TLS 1.3 groups), HPKE, standard key encodings
with envelope encryption, and two TLS integrations (an OpenSSL 3 provider and a rustls
provider).

> [!WARNING]
> **Know what you are deploying.**
> Of the newer schemes, only ML-KEM, ML-DSA, SLH-DSA, LMS / HSS (verification only) and Ascon
> are final NIST standards; FrodoKEM and Classic McEliece are ISO standards that NIST has not
> selected. The other post-quantum and symmetric schemes are candidates or pre-drafts that can
> still change or be broken; do not protect long-lived data with them. The classical
> primitives and HPKE in its base form follow final standards and RFCs, but X25519 and ECDH
> are not post-quantum on their own. X-Wing and the post-quantum HPKE suites follow
> Internet-Drafts and are provisional.
> The code has been tested and checked for timing leaks as described below, but it has had
> no independent external security audit. See [Security notes](#security-notes) and the
> complete list in [`LIMITATIONS.md`](LIMITATIONS.md).

## Contents

- [What is inside](#what-is-inside)
- [Which cipher for which job](#which-cipher-for-which-job)
- [Quick start](#quick-start)
- [Using the library](#using-the-library)
- [TLS integrations](#tls-integrations)
- [Defaults](#defaults)
- [Build options](#build-options)
- [Tests](#tests)
- [Timing side-channel checks](#timing-side-channel-checks)
- [Security notes](#security-notes)
- [Python and Rust ports](#python-and-rust-ports)
- [Repository layout](#repository-layout)
- [Licences](#licences)

## What is inside

### Final NIST standards

| Scheme | Library | What it does | Standard | Parameter sets |
|---|---|---|---|---|
| **ML-KEM** | `nc_mlkem` | Key exchange (lattice KEM) | FIPS 203 | 512, 768, 1024 |
| **ML-DSA** | `nc_mldsa` | Signatures (lattice) | FIPS 204 | 44, 65, 87 |
| **SLH-DSA** | `nc_slhdsa` | Signatures (hash-based) | FIPS 205 | all 12 |
| **LMS / HSS** | `nc_lms` | Signature **verification only** (stateful hash-based; no key generation, no signing, by decision: see `include/nc_lms.h`) | SP 800-208, RFC 8554 | all 20 LMS and 16 LM-OTS sets (SHA-256, SHA-256/192, SHAKE256/256, SHAKE256/192), HSS with 1 to 8 levels |
| **Ascon** | `nc_ascon` | Lightweight AEAD, hash, XOF, CXOF | SP 800-232 | AEAD128, Hash256, XOF128, CXOF128 |

### Selected, standard in preparation

| Scheme | Library | What it does | Status |
|---|---|---|---|
| **HQC** | `nc_hqc` | Key exchange (code-based KEM), HQC-1, -3, -5 | Selected by NIST in March 2025; draft FIPS in progress |

### ISO standard, not selected by NIST

| Scheme | Library | What it does | Status |
|---|---|---|---|
| **FrodoKEM** | `nc_frodokem` | Key exchange (KEM on plain, unstructured LWE), FrodoKEM-640, -976, -1344, each with AES or SHAKE for the matrix A; the standard (salted) variant only, not eFrodoKEM | ISO/IEC 18033-2:2006/Amd 2:2026; draft-longa-cfrg-frodokem-04 (individual draft). Recommended by BSI (976, 1344) and ENISA; NIST round-3 alternate, not selected. Keys and ciphertexts of 10 to 43 KB ([`src/frodokem/README.md`](src/frodokem/README.md)) |
| **Classic McEliece** | `nc_mceliece` | Key exchange (code-based KEM; public keys of 261 KB to 1.36 MB) | Round-4 specification of 2022-10-23; standardised by ISO in June 2026 (460896, 6688128, 6960119, 8192128 with their f, pc and pcf variants); not standardised by NIST. Parameter sets: mceliece348864, 460896, 6688128, 6960119, 8192128 and their f variants; not the pc and pcf variants. C and the Python native backend; no Rust or pure-Python port yet ([`src/mceliece/README.md`](src/mceliece/README.md)) |

### Round-3 signature candidates (NIST IR 8610)

| Scheme | Library | Family | Parameter sets |
|---|---|---|---|
| **FAEST** | `nc_faest` | VOLE-in-the-head over AES | all 12 |
| **MAYO** | `nc_mayo` | Multivariate | all 4 |
| **UOV** | `nc_uov` | Multivariate | all 12 (classic, compressed public key, both keys compressed) |
| **QR-UOV** | `nc_qruov` | Multivariate | all 30 |
| **SNOVA** | `nc_snova` | Multivariate | the 9 SHAKE sets of 18 |
| **MQOM** | `nc_mqom` | MPC-in-the-head | all 18 |
| **SDitH** | `nc_sdith` | Code-based VOLE-in-the-head | all 12 |
| **SQIsign** | `nc_sqisign` | Isogenies | levels 1, 3, 5 |

### Symmetric proposals (NIST pre-drafts)

| Scheme | Library | What it does | Status |
|---|---|---|---|
| **Rijndael-256** | `nc_rijndael256` | Block cipher with a 256-bit block | SP 800-197 pre-draft |
| **wGCM** | `nc_wgcm` | AEAD over Rijndael-256 | SP 800-38D Rev. 1 pre-draft. **Provisional** |
| **Accordion** | `nc_accordion` | Tweakable wide-block encryption (for example for storage): HCTR2, CHCTR2, HCTR2 over Rijndael-256 | SP 800-197A pre-draft. HCTR2-Rijndael-256 is **experimental** |

### Classical primitives, hybrids, HPKE and key management

These eight libraries are not new ciphers. They are the established building blocks that the
post-quantum schemes are deployed with, plus the constructions that combine both.

The library holds only the classical parts that its post-quantum parts need. X25519, P-256
and P-384 are in it because they are the classical halves of the hybrid key exchanges
(X25519MLKEM768, X-Wing, SecP256r1MLKEM768 and SecP384r1MLKEM1024; in HPKE MLKEM768-P256,
MLKEM1024-P384 and X-Wing) and the DHKEMs of plain HPKE (RFC 9180), which are kept for
interoperability. No default uses them alone. The library contains no classical signature
scheme: no RSA, no ECDSA, no Ed25519. It has no P-521 either, because no hybrid uses that
curve, and therefore no DHKEM(P-521) in HPKE.

| Library | What it does | Standard | Status |
|---|---|---|---|
| `nc_hash` | SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/256; SHA3-224/256/384/512, SHAKE128, SHAKE256 | FIPS 180-4, FIPS 202 | Final standards |
| `nc_kdf` | HMAC and HKDF over every fixed-length hash of `nc_hash` | FIPS 198-1 / RFC 2104, RFC 5869 | Final standard, RFCs |
| `nc_aead` | AES-GCM with 128-, 192- and 256-bit keys (AES-256-GCM is the default), ChaCha20-Poly1305, AES key wrap KW and KWP, nonce generator | SP 800-38D, RFC 8439, SP 800-38F (RFC 3394, RFC 5649) | Final standards, RFC |
| `nc_x25519` | X25519 Diffie-Hellman. **Not post-quantum**; here as the classical half of the hybrids | RFC 7748 | RFC |
| `nc_ecdh` | ECDH on P-256 and P-384. **Not post-quantum**; here as the classical half of the hybrids | SP 800-56A Rev. 3 (primitive), curves of FIPS 186-4 / SP 800-186, encodings of RFC 8446 | Final standards, RFC |
| `nc_hybrid` | X-Wing (a general hybrid KEM over ML-KEM-768 and X25519) | draft-connolly-cfrg-xwing-kem-11 | **Provisional**: Internet-Draft |
| | The hybrid TLS 1.3 groups X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024. Building blocks for a TLS stack, not general KEMs | RFC 10024 | RFC |
| `nc_hpke` | HPKE, encryption to a public key: the DHKEMs over P-256, P-384 and X25519 (not DHKEM(P-521) and DHKEM(X448), the other two KEMs of the RFC), HKDF, modes Base, PSK, Auth, AuthPSK | RFC 9180 | RFC (not post-quantum) |
| | HPKE with ML-KEM-512/768/1024 and with the hybrid KEMs MLKEM768-P256, MLKEM1024-P384, MLKEM768-X25519 (X-Wing); one-stage KDFs over SHAKE and TurboSHAKE | draft-ietf-hpke-pq-05 and the drafts it builds on | **Provisional**: Internet-Drafts |
| `nc_keys` | DER, SubjectPublicKeyInfo, PKCS#8 and PEM for ML-KEM, ML-DSA, SLH-DSA and X25519 keys | X.690 (DER subset), RFC 5280, RFC 5958, RFC 7468, RFC 9935, RFC 9881, RFC 9909, RFC 8410 | RFCs |
| | Raw container for keys without a standard encoding (HQC, the round-3 candidates); wrapped-key container with AES-256-KWP or HPKE, key hierarchy over HKDF, re-wrap; tool `tools/keys/nc_keytool.py` | Formats of this library. The primitives inside are SP 800-38F, RFC 5869 and HPKE | **Not a standard.** No other software reads these containers; with a post-quantum or hybrid HPKE suite also provisional |

AES in `nc_aead` is a bitsliced implementation without tables, and GHASH is a carry-less
multiplication without tables. On x86-64 and AArch64 processors that have them, AES-NI with
PCLMULQDQ or the ARMv8 Cryptography Extensions are used instead, chosen at run time (see
[Build options](#build-options)). The field arithmetic of `nc_x25519` and `nc_ecdh` is taken
unchanged from fiat-crypto, where it is generated from a specification and proven correct
against it; the code around it (ladder, group law, API) is written for this library and is
covered by tests, not by a proof.

Each scheme has its own page, `src/<scheme>/README.md`, with the exact upstream version, the
parameter sets, key and signature sizes, the test vectors used and every change made to the
upstream code.

<details>
<summary>Which code each scheme is based on</summary>

| Scheme | Code base | Licence |
|---|---|---|
| ML-KEM | mlkem-native v2.1.0 (portable C, and its x86_64 / AArch64 assembly chosen at run time) | Apache-2.0 / ISC / MIT |
| ML-DSA | mldsa-native v2.1.0 | Apache-2.0 / ISC / MIT |
| SLH-DSA | slhdsa-c @4d41884 | Apache-2.0 / ISC / MIT |
| Ascon | ascon-c @446347f | CC0 |
| HQC | pqc-hqc v5.1.1 | Public domain |
| FrodoKEM | PQCrypto-LWEKE v1.1 (portable FAST_GENERIC code, standard FrodoKEM only) | MIT (AES and SHA-3 files: public domain) |
| Classic McEliece | libmceliece-20260622, vec implementation | Public domain (CC0 / 0BSD / MIT-0 / MIT as alternatives) |
| FAEST | faest-ref v3.1.0 (release package of 2026-12-19; FAEST specification v3.0, the round-3 version) | MIT |
| MAYO | MAYO-C @eb67d6a (round-3 parameters) | Apache-2.0 |
| UOV | pqov `round3` @7409e03 | CC0 / Apache-2.0 |
| QR-UOV | qruov `round3` @bd284d2 (OpenSSL replaced) | 0BSD |
| SNOVA | SNOVA v3.1 @bad3360 | MIT |
| MQOM | MQOM v3.0.0 (round-3 package) | MIT |
| SDitH | SDitH v3.0.0 | Apache-2.0 |
| SQIsign | the-sqisign `nist-v3` (no GMP) | Apache-2.0 |
| Rijndael-256, wGCM, Accordion | Written for this library (HCTR2 checked against Google's vectors) | MIT |
| LMS / HSS verification (`nc_lms`) | Written for this library from RFC 8554 and SP 800-208, over `nc_hash` | MIT |
| `nc_hash`, `nc_kdf`, `nc_aead`, `nc_hybrid`, `nc_hpke`, `nc_keys` | Written for this library. `nc_aead` follows two published designs without copying code: the bitsliced AES of BearSSL's `aes_ct64` with the S-box circuit of Boyar and Peralta, and the carry-less multiplication of BearSSL's `ghash_ctmul64` (see `src/aead/README.md`) | MIT |
| `nc_x25519` | Ladder and API written for this library; field arithmetic from fiat-crypto @88d4884b1206953d47654a6d91b0fab7849a4866, unchanged | MIT; fiat-crypto: MIT OR Apache-2.0 OR BSD-1-Clause, used under MIT |
| `nc_ecdh` | Group law, scalar multiplication and API written for this library; field arithmetic from fiat-crypto, the same commit, unchanged | MIT; fiat-crypto: MIT OR Apache-2.0 OR BSD-1-Clause, used under MIT |

</details>

<details>
<summary>What is deliberately not included</summary>

- HAWK. Its authors withdrew it on 2026-07-29 after a key-recovery attack, so it was removed
  from this library in all three languages.
- Round-2 signature candidates that did not advance: CROSS, LESS, Mirath, PERK, RYDE.
- The nine AES variants of SNOVA. They differ from the nine included SHAKE variants only in
  how the public matrices are expanded.
- A TLS stack. TLS comes from OpenSSL or rustls, and the library plugs into them, see
  [TLS integrations](#tls-integrations).
- Classical signatures: RSA, ECDSA and Ed25519. The library holds only the classical parts
  that its post-quantum parts need, and no post-quantum construction in it needs a classical
  signature. The key encodings of RFC 8410 cover X25519 only; an Ed25519 key is refused as
  unsupported.
- The curves P-521, X448 and Ed448, and with them DHKEM(P-521) and DHKEM(X448) of RFC 9180:
  no hybrid of the library uses them.
- The stateful hash-based signatures: LMS / HSS verification only; XMSS not implemented.
  Signing a stateful scheme needs a guarantee that no one-time key is ever used twice, also
  after a crash or a restore from a backup, which a software library cannot give (SP 800-208
  Section 8.1 places it in a hardware module); `nc_lms` therefore only verifies.
- Areas where NIST runs no evaluation rounds yet: format-preserving encryption (SP 800-38G
  revision), fully homomorphic encryption, multi-party and threshold schemes (IR 8214C),
  zero-knowledge proofs, private set intersection.

</details>

## Which cipher for which job

Data needs protection in three states: **in transit** (on the network), **at rest** (on a disk
or in a backup) and **in use** (in memory while it is processed). The tables compare what is
deployed today with the best newer option in this library, and say why to consider it.

Two quantum algorithms drive most of the changes:

- **Shor's algorithm** breaks RSA, Diffie-Hellman and elliptic curves completely, at every key
  size. A large quantum computer would recover the private key from the public key. Larger
  keys do not help; the mathematics has to change.
- **Grover's algorithm** speeds up key search for symmetric ciphers and hashes, but only
  quadratically, and it parallelises badly. The answer is a larger margin, not a new design:
  256-bit keys and hash outputs of at least 256 bits.

A third reason is not about quantum computers at all: several classic modes have
**birthday limits** that come from the 128-bit block of AES, and newer designs remove them.

"Harvest now, decrypt later" decides the urgency. An attacker can record encrypted traffic or
copy encrypted files today and decrypt them once a quantum computer exists. Key exchange and
key wrapping are therefore urgent now. Signatures are less urgent, because a forged signature
needs the quantum computer at the moment of the attack.

The column **CNSA 2.0** says whether the option is in the Commercial National Security
Algorithm Suite 2.0, the suite of the US National Security Agency (NSA) for US national
security systems (NSS). The suite is short:

| | Algorithm | Specification | Parameters |
|---|---|---|---|
| General purpose | AES | FIPS 197 | 256-bit keys |
| | ML-KEM | FIPS 203 | ML-KEM-1024 |
| | ML-DSA, for signatures in any use case, including firmware and software signing | FIPS 204 | ML-DSA-87 |
| | SHA | FIPS 180-4 | SHA-384 or SHA-512 |
| Allowed in specific applications | LMS and XMSS, for signing firmware and software (this library: LMS / HSS verification only; XMSS not implemented) | SP 800-208 | all parameter sets |
| | SHA-3, for internal hardware functionality only (for example boot-up integrity checks) | FIPS 202 | SHA3-384 or SHA3-512 |

The same document answers questions about algorithms that are in this library but not in the
suite:

- **SLH-DSA** "is not part of CNSA and is not approved for any use in NSS".
- **SHA-3 and SHAKE** are not approved as a general-purpose hash. Outside the hardware case of
  the table they may be used only where the standard of an approved algorithm prescribes
  them. Key derivation functions are to be built from the hashes or block ciphers of the
  suite.
- **HashML-DSA**, the pre-hash mode of ML-DSA, is not allowed at present.
- **Hybrids.** NSA does not require hybrids. Where NSA has given public guidance on a hybrid,
  only the hybrid it identified counts as compliant; the example it names is key
  establishment in IKEv2. The document names none of the hybrids of this library.
- **Ascon.** NSA does not intend to add the results of NIST's Lightweight Cryptography
  effort: their targeted security is "substantially less than AES-256, rendering them
  generally unsuitable for NSS use cases".
- **The round-3 signature candidates.** NSA does not expect to integrate the results of
  NIST's Signature On-Ramp into future versions of the suite, and does not currently plan to
  add future NIST post-quantum standards.

"No" in the column means "not in that suite"; it does not mean "weak". The tables keep the
recommendations of this library. Its first choice is the highest security category it has:
ML-KEM-1024 and ML-DSA-87, which are also the parameter sets of CNSA 2.0, and as hybrids
SecP384r1MLKEM1024 in TLS and MLKEM1024-P384 in HPKE. The smaller sets (ML-KEM-768,
ML-DSA-65, X25519MLKEM768, X-Wing) stay in the tables as the alternative where size or speed
decides. Several recommendations still differ from CNSA 2.0: the hybrid groups and hybrid
KEMs themselves, HPKE suites with HKDF-SHA256 or with a SHAKE or TurboSHAKE KDF,
ChaCha20-Poly1305, X25519, SLH-DSA for firmware, SHA-3 and Ascon. The column states the
difference and does not judge it: CNSA 2.0
is a requirement for national security systems, and NSA mandates it for nobody else. Being
in the suite also says nothing about this implementation: libnewciphers is not a validated
module and claims no conformance to CNSA 2.0.

Source: NSA, "Commercial National Security Algorithm Suite 2.0 and Quantum Computing
Frequently Asked Questions", Cybersecurity Information Sheet U/OO/6072712-26, PP-26-3194,
October 2026, Ver. 2.2. It was read on 2026-12-19 in the Internet Archive copy (capture of
2026-12-09) of
`https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF`; the NSA
server itself answers HTTP 403 to clients that are not browsers. For TLS, the Internet-Draft
of the NSA authors, draft-becker-cnsa2-tls-profile-06 (30 October 2026), is the secondary
reference.

### Data in transit

| Job | In use today | Problem | Best newer option here | Why consider it | CNSA 2.0 |
|---|---|---|---|---|---|
| Key exchange (TLS, SSH, IPsec, messaging) | ECDH (X25519, P-256), RSA, DH | **Shor**; recorded traffic can be decrypted later | **ML-KEM-1024** (FIPS 203); ML-KEM-768 where size or speed decides. In TLS 1.3 as a hybrid: **SecP384r1MLKEM1024**; X25519MLKEM768 or SecP256r1MLKEM768 as the smaller and faster alternative (RFC 10024, `nc_hybrid`) | Final standard; fast. The price of the highest category: public key and ciphertext of 1568 bytes each, against 1184 and 1088 bytes for ML-KEM-768; in TLS, key shares of 1665 bytes each for SecP384r1MLKEM1024, against 1216 and 1120 bytes for X25519MLKEM768. The hybrid stays secure if either ML-KEM or the curve holds, which is the prudent form while confidence in lattices grows | ML-KEM-1024: yes. ML-KEM-768: no. The hybrid groups: no. NSA does not require hybrids and counts only a hybrid it has identified itself as compliant; its document names none of these groups |
| Key exchange, second line | the same | A break of lattices would hit ML-KEM | **HQC** | Code-based, so it rests on a different problem. Selected by NIST as backup; standard not final yet | No. NSA does not currently plan to add future NIST post-quantum standards |
| Encrypting a message to a public key, without a handshake | ECIES, RSA-OAEP, HPKE with X25519 or P-256 (RFC 9180) | **Shor**; a stored message is a "harvest now" target | **HPKE** (`nc_hpke`) with a hybrid KEM or ML-KEM; first choice **MLKEM1024-P384 with HKDF-SHA384 and AES-256-GCM** (encapsulated key of 1665 bytes; MLKEM768-X25519, which is X-Wing, has 1120 and is the smaller alternative). **Provisional** | One construction for KEM, key derivation and AEAD. The post-quantum suites follow Internet-Drafts and can still change; the RFC 9180 suites are final but not post-quantum | ML-KEM-1024, HKDF-SHA384 or HKDF-SHA512 and AES-256-GCM use only algorithms of the suite. ML-KEM-768, the hybrid KEMs, HKDF-SHA256, the SHAKE and TurboSHAKE KDFs and ChaCha20-Poly1305 are not in it. The NSA document does not mention HPKE, so no suite of this library is claimed to be compliant |
| Server and client authentication, certificates | RSA, ECDSA, Ed25519 | **Shor**; no "harvest now" risk, but certificates live for years | **ML-DSA-87** (FIPS 204); ML-DSA-65 where size or speed decides | Final standard; fast. The price of the highest category: a signature of 4627 bytes and a public key of 2592 bytes, against 3309 and 1952 bytes for ML-DSA-65 and a signature of 64 bytes for Ed25519 | ML-DSA-87: yes. ML-DSA-65: no. HashML-DSA (pre-hash signing): not allowed at present |
| Authentication on constrained links | ECDSA, Ed25519 | **Shor**; ML-DSA signatures may be too large | MAYO, UOV, SNOVA, SQIsign (candidates) | Signatures of about 100 to 500 bytes at level 1 (UOV 96, SQIsign 200, MAYO 239). Candidates only: evaluate, do not deploy for long-lived trust | No. NSA does not expect to integrate the results of the Signature On-Ramp |
| Bulk encryption of the channel | AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 | **Grover** weakens 128-bit keys in theory; GCM has nonce and volume limits | Keep **AES-256-GCM** or ChaCha20-Poly1305 (both in `nc_aead`). **wGCM** (provisional) | 256-bit keys answer Grover. wGCM uses a 256-bit block, which lifts GCM's random-nonce and message-size limits; wait for the final NIST text | AES-256-GCM: AES with 256-bit keys is in the suite (the NSA document names the cipher, not a mode). AES-128-GCM, ChaCha20-Poly1305, wGCM: no |
| Bulk encryption on small devices | AES-CCM, AES-GCM | Cost in code size and energy; side channels of table-based AES | **Ascon-AEAD128** (SP 800-232) | Final standard for constrained devices; easy to implement in constant time. 128-bit key, so not for the highest level | No. NSA does not intend to add the Ascon family: its targeted security is "substantially less than AES-256" |

### Data at rest

| Job | In use today | Problem | Best newer option here | Why consider it | CNSA 2.0 |
|---|---|---|---|---|---|
| Disk and sector encryption | AES-XTS, AES-CBC-ESSIV | Not quantum: XTS works on 16-byte blocks, so an attacker sees which block changed and can tamper block by block; per-key data limits | **HCTR2** over AES-256 (Accordion); **CHCTR2** for very large volumes | Wide-block: the whole sector is one block, so any change scrambles all of it. Same length as the plaintext. 256-bit key against **Grover**; CHCTR2 goes beyond the birthday bound | No: AES with 256-bit keys is in the suite, but HCTR2 and CHCTR2 are proposals, not standards |
| Wrapping file, backup and database keys | RSA-OAEP, ECIES; AES key wrap under a symmetric key | **Shor** for the public-key methods; stored data is the classic "harvest now" target and often must stay secret for decades | **AES-256-KWP** (SP 800-38F) under a symmetric key: a final standard and quantum-safe, the fail-safe choice for keys that must stay readable for decades. To wrap to a public key: HPKE with the default suite of `nc_keys`, **MLKEM1024-P384 with HKDF-SHA384 and AES-256-GCM** (**provisional**). `nc_keys` packs either into a container | The data key stays symmetric; only the wrapping changes. Re-wrap old archives (`nc_keys_rewrap`), because copies made today stay breakable. No choice is both final and post-quantum for public-key wrapping: the HPKE binding of the default suite follows Internet-Drafts, so use it where the system can re-wrap | AES-256-KWP uses AES with 256-bit keys, which is in the suite. ML-KEM-1024, the post-quantum half of the default suite: yes; the hybrid KEM MLKEM1024-P384 itself: no (NSA counts only a hybrid it has identified itself). The NSA document mentions neither HPKE nor a container format |
| Encrypting the files themselves | AES-256-GCM, AES-256-CBC with HMAC | **Grover** only; fine with 256-bit keys | Keep **AES-256-GCM** (`nc_aead`); wGCM later | No urgent change. Check that no 128-bit keys or short tags remain, and keep to the nonce and data limits of GCM | AES-256-GCM: AES with 256-bit keys is in the suite. wGCM: no |
| Firmware, software and document signatures | RSA, ECDSA | **Shor**; signatures must stay valid for the lifetime of the product | **SLH-DSA** (FIPS 205) in one of its 256-bit sets (SLH-DSA-SHA2-256s, -SHA2-256f, -SHAKE-256s, -SHAKE-256f), or **ML-DSA-87** | SLH-DSA relies only on hash functions, the most conservative assumption; its signatures are large (29,792 bytes for the 256s sets and 49,856 bytes for the 256f sets; the smallest sets, 128s, have 7,856 bytes) and signing is slow, which matters little for firmware | ML-DSA-87: yes, also for firmware and software signing. SLH-DSA: no; it "is not part of CNSA and is not approved for any use in NSS". LMS and XMSS (SP 800-208) are allowed for firmware and software signing; this library implements LMS / HSS verification only (`nc_lms`, for checking such signatures; signing belongs in a hardware module), XMSS not at all |
| Integrity, fingerprints, password hashing input | SHA-256, SHA-3 | **Grover** and quantum collision search reduce the margin of short hashes | Keep SHA-2 and SHA-3 with at least 256 bits, **SHA-384** or SHA-512 for the highest level (all in `nc_hash`); **Ascon-Hash256** on small devices | No break; only output length matters | SHA-384, SHA-512: yes. SHA-256: no. SHA-3 and SHAKE: not approved as a general-purpose hash (SHA3-384 and SHA3-512 only for internal hardware functionality). Ascon-Hash256: no |

### Data in use

Data in use is protected mainly by isolation (trusted execution environments, memory
encryption by the processor) and by computing on encrypted data (homomorphic encryption,
multi-party computation). This library contains none of these: NIST runs no evaluation
rounds for them yet. It contributes the pieces around them.

| Job | In use today | Problem | Best newer option here | Why consider it | CNSA 2.0 |
|---|---|---|---|---|---|
| Attestation of an enclave or device | ECDSA, RSA signatures | **Shor**; a forged attestation makes a hostile machine look trusted | **ML-DSA-87**; ML-DSA-65 where the report must stay small (signature 3309 instead of 4627 bytes) | Final standard; drop-in for the signature step of the attestation report | ML-DSA-87: yes. ML-DSA-65: no |
| Sending secrets into an enclave | ECDH, RSA key transport | **Shor**, with "harvest now" | **ML-KEM-1024**; ML-KEM-768 where size or speed decides; HPKE (`nc_hpke`) where one message has to carry the secret (**provisional** with ML-KEM) | Same role as in transit: agree the session key that carries the data in | ML-KEM-1024: yes. ML-KEM-768: no. HPKE is not mentioned in the NSA document |
| Keys in memory while they are used | Any cipher, implemented with tables or secret-dependent branches | Not quantum: **timing side channels** leak the key to a neighbour on the same machine | The constant-time implementations of this library, and `nc_memzero()` | The timing behaviour was measured, see [Timing side-channel checks](#timing-side-channel-checks). SQIsign signing is the exception | Not an algorithm choice |
| Memory and swap encryption | AES-XTS in the processor | Narrow-block weaknesses as for disks | **HCTR2** (Accordion) as a design option | Wide-block modes are what NIST's accordion effort aims at; not available in current processors | No |
| Computing on encrypted data | Homomorphic encryption (CKKS, BFV, TFHE), multi-party computation | Slow and specialised; the lattice-based schemes are already believed to resist **Shor** | Not in this library | See "What is deliberately not included" above | No. The NSA document lists homomorphic encryption among the areas without a generally approved solution |

How to read "best option": for anything that must stay secure for years, use the final
standards (ML-KEM, ML-DSA, SLH-DSA, Ascon, and AES-256-GCM, SHA-2 and SHA-3 for the symmetric
part). The candidates and pre-drafts are listed for evaluation and planning, and so are the
constructions that follow Internet-Drafts (X-Wing, HPKE with post-quantum KEMs).

Not everything a deployment needs is in the library, but more than the algorithms is:

- **In the library:** hybrid key establishment (`nc_hybrid`), AES-GCM, ChaCha20-Poly1305 and
  AES key wrap (`nc_aead`), hashes and key derivation (`nc_hash`, `nc_kdf`), HPKE
  (`nc_hpke`), and a key-management layer (`nc_keys`: standard key files, a wrapped-key
  container, a key hierarchy and re-wrapping).
- **Through an integration:** TLS. The library has no TLS stack of its own, on purpose; it
  plugs into OpenSSL 3 and rustls, see [TLS integrations](#tls-integrations).
- **Not in the library:** LMS / HSS signing and key generation (`nc_lms` verifies only) and
  XMSS; RSA, ECDSA and
  Ed25519 (no classical signature scheme at all);
  X.509 certificates, CMS and encrypted PKCS#8; password-based key derivation; access to an HSM, a
  TPM or a cloud key service (the library itself has no TPM access; the optional, separately
  built tool [`tools/tpm-seal`](tools/tpm-seal/README.md) seals an `nc_keys` key-encryption key
  in a TPM 2.0 with tpm2-tss, Linux, Windows untested); a key server with policy, access control
  or audit log. `nc_keys` is a stateless library layer: it stores nothing and enforces no policy.

Its own limits are in [`LIMITATIONS.md`](LIMITATIONS.md).

## Quick start

You need a C11 compiler with GNU extensions (GCC or clang), CMake 3.16 or newer, and Ninja or
Make. No other dependencies: no OpenSSL, no GMP, no separate assembler. (`nc_mlkem` contains
upstream assembly for x86_64 and AArch64; GCC and clang assemble it themselves. With another
compiler, or with `-DNC_MLKEM_NATIVE=OFF`, the library is portable C only.)

```sh
git clone https://github.com/dcasota/libnewciphers.git
cd libnewciphers
cmake -S . -B build -G Ninja
cmake --build build
ctest --test-dir build --output-on-failure
```

The build is large (1,713 steps for the whole tree with `-DNC_BUILD_SHARED=ON`), because
every parameter set is compiled separately.
The full test run takes 8 to 13 minutes with two tests at a time (`ctest -j 2`; two runs on
the development machine on 2026-12-20, the slower one while other jobs were running); UOV
and QR-UOV take most of it.

Tested with:

| Platform | Compiler |
|---|---|
| Windows 11 | MinGW-w64 GCC 13.2 |
| Linux (Photon OS 5) | GCC 12.5, clang 22 |
| Linux (Ubuntu) | GCC 13.4, GCC 15.2 (before the latest changes; since then only the common code) |

MSVC is not supported.

## Using the library

The same schemes, parameter sets and functions exist in C, in Rust and in Python, and the
three give the same keys, ciphertexts and signatures for the same random bytes. This section
describes each language in the same order: how to get and build it, an example, errors,
randomness, tests, and what is known about its security. The example is the same in all
three: an ML-KEM-1024 key exchange, AES-256-GCM encryption and an ML-DSA-87 signature, the
highest security category of each. That choice costs size: an ML-KEM-1024 public key and
ciphertext have 1568 bytes each (ML-KEM-768: 1184 and 1088), an ML-DSA-87 signature has
4627 bytes and its public key 2592 (ML-DSA-65: 3309 and 1952). The smaller sets have the
same functions under the names `mlkem_768` and `mldsa_65`.

| | C | Rust | Python |
|---|---|---|---|
| Where | `include/`, `src/` | [`src_rust/`](src_rust/README.md) | [`src_python/`](src_python/README.md) |
| What it is | One static library per scheme, and optionally one shared library with all of them | One crate per scheme, written again in safe Rust. It does not call the C code | Package `newciphers` with two backends behind one API: the C library through `ctypes` (`native`, the default) and a pure-Python port (`pure`) |
| Needs | A C11 compiler with GNU extensions (GCC or clang), CMake 3.16 or newer | Rust 1.83 or newer; one external crate, `getrandom` | Python 3.11 or newer, no third-party packages; for `native` the shared library, built once |
| Timing behaviour | Measured, see [Timing side-channel checks](#timing-side-channel-checks) | Not measured | `native`: that of the C library. `pure`: not constant-time |

### What is the same in every language

- **Names.** A C function `nc_<scheme>_<set>_<operation>` is the function `<operation>` of
  one module per parameter set in Rust and of one object per parameter set in Python:
  `nc_mlkem_768_keypair()` is `nc_mlkem::mlkem_768::keypair()` and
  `newciphers.mlkem.mlkem_768.keypair()`. A function without a parameter set keeps its name
  without the `nc_` prefix: `nc_aead_aes_gcm_seal()` is `nc_aead::aead_aes_gcm_seal()` and
  `newciphers.aead.aead_aes_gcm_seal()`. Where a crate or package departs from this, the
  table in [Function families](#function-families-in-the-three-languages) says so.
- **Arguments.** Rust and Python take the C inputs in the C order, without output buffers and
  lengths, and return the C outputs: `nc_mldsa_65_sign(sig, &siglen, msg, msglen, sk)` is
  `sign(msg, sk)`. HPKE and the key-management layer have a shape of their own in each
  language; their pages describe it.
- **Sizes** are constants: `NC_<SCHEME>_<SET>_PUBLICKEYBYTES`, `_SECRETKEYBYTES`,
  `_CIPHERTEXTBYTES` and `_BYTES` in C (shared-secret size for a KEM, maximum signature size
  for a signature scheme); `PUBLICKEYBYTES`, `SECRETKEYBYTES`, `CIPHERTEXTBYTES` and `BYTES`
  of the module or object in Rust and Python.
- **Signatures are detached:** the signature is returned separately from the message.
- **Verification accepts arbitrary bytes.** A malformed or wrong-length signature is simply
  "not valid", in every language.
- **A failing random generator is an error,** never a fall-back to another source: key
  generation, signing and encapsulation report it.
- **A failed tag check returns no plaintext.**

### C

#### Get and build it

The requirements and the first build are in [Quick start](#quick-start), the options in
[Build options](#build-options). To use the library from your own CMake project, add it as a
subdirectory:

```cmake
add_subdirectory(libnewciphers)
target_link_libraries(my_app PRIVATE newciphers::nc_mlkem newciphers::nc_mldsa)   # only what you need
```

Or install it once and find it as a package:

```sh
cmake -S . -B build -G Ninja -DCMAKE_INSTALL_PREFIX=/opt/newciphers
cmake --build build && cmake --install build
```

```cmake
find_package(newciphers 0.1 REQUIRED COMPONENTS mlkem mldsa)
target_link_libraries(my_app PRIVATE newciphers::nc_mlkem newciphers::nc_mldsa)
```

`-DNC_BUILD_SHARED=ON` additionally builds one shared library `libnewciphers` (`.dll`, `.so`
or `.dylib`) that contains every scheme, for use from other languages.

The installation includes the licences: the MIT licence of this library and the licence files
of every third-party scheme, in `share/licenses/newciphers/`. `cpack` in the build directory
packs the same files into a `.zip` and a `.tar.gz`.

Release archives (`libnewciphers-<version>-<platform>.zip` and `.tar.gz`: static libraries,
the shared library, headers, the CMake package and the licences, for six platforms) are made
by the procedure in [`docs/RELEASING.md`](docs/RELEASING.md) and published as pre-releases
on the [releases page](https://github.com/dcasota/libnewciphers/releases) (since v0.1.0 of
2026-12-20); what is known about the binaries is in
[`LIMITATIONS.md`](LIMITATIONS.md), section "Release binaries".

Each scheme has exactly one public header, `include/nc_<scheme>.h`. Every exported symbol
starts with `nc_<scheme>_`, so schemes never clash with each other or with your code. The
shared library exports exactly the functions these headers declare, on every platform
(`src/common/nc_exports.txt`); on macOS this rests on symbol visibility instead of a linker
export list (see `LIMITATIONS.md`).

#### Example

```c
#include "nc_mlkem.h"
#include "nc_aead.h"
#include "nc_mldsa.h"

int main(void)
{
    static const uint8_t msg[5] = { 'h', 'e', 'l', 'l', 'o' };
    static const uint8_t aad[6] = { 'h', 'e', 'a', 'd', 'e', 'r' };

    /* 1. ML-KEM-1024: the receiver makes a key pair, both sides get the same 32 bytes */
    uint8_t kem_pk[NC_MLKEM_1024_PUBLICKEYBYTES], kem_sk[NC_MLKEM_1024_SECRETKEYBYTES];
    uint8_t ct[NC_MLKEM_1024_CIPHERTEXTBYTES];
    uint8_t ss_sender[NC_MLKEM_1024_BYTES], ss_receiver[NC_MLKEM_1024_BYTES];

    if (nc_mlkem_1024_keypair(kem_pk, kem_sk) != 0) return 1;
    if (nc_mlkem_1024_encaps(ct, ss_sender, kem_pk) != 0) return 1;
    if (nc_mlkem_1024_decaps(ss_receiver, ct, kem_sk) != 0) return 1;

    /* 2. AES-256-GCM: seal writes ciphertext || 16-byte tag, open checks the tag first */
    uint8_t key[NC_AEAD_AES_GCM_KEYBYTES], nonce[NC_AEAD_AES_GCM_NONCEBYTES];
    uint8_t sealed[sizeof msg + NC_AEAD_AES_GCM_TAGBYTES], opened[sizeof msg];

    if (nc_randombytes(key, sizeof key) != 0) return 1;
    if (nc_aead_random_nonce(nonce) != 0) return 1;       /* never reuse a nonce with a key */
    if (nc_aead_aes_gcm_seal(key, sizeof key, nonce, aad, sizeof aad,
                             msg, sizeof msg, sealed) != 0) return 1;
    if (nc_aead_aes_gcm_open(key, sizeof key, nonce, aad, sizeof aad,
                             sealed, sizeof sealed, opened) != 0) {
        return 1;                                         /* forged or damaged: opened is zeroed */
    }

    /* 3. ML-DSA-87: detached signature */
    uint8_t sig_pk[NC_MLDSA_87_PUBLICKEYBYTES], sig_sk[NC_MLDSA_87_SECRETKEYBYTES];
    uint8_t sig[NC_MLDSA_87_BYTES];
    size_t  siglen;

    if (nc_mldsa_87_keypair(sig_pk, sig_sk) != 0) return 1;
    if (nc_mldsa_87_sign(sig, &siglen, msg, sizeof msg, sig_sk) != 0) return 1;
    if (nc_mldsa_87_verify(sig, siglen, msg, sizeof msg, sig_pk) != 0) {
        return 1;                                         /* signature is not valid */
    }

    nc_memzero(kem_sk, sizeof kem_sk);                    /* wipe secrets when done */
    nc_memzero(sig_sk, sizeof sig_sk);
    nc_memzero(key, sizeof key);
    nc_memzero(ss_sender, sizeof ss_sender);
    nc_memzero(ss_receiver, sizeof ss_receiver);
    return 0;
}
```

Link it with `newciphers::nc_mlkem`, `newciphers::nc_aead` and `newciphers::nc_mldsa`.

#### Errors

- Every function returns `0` on success and non-zero on failure. No function terminates the
  process or prints anything; a failing random generator, a failed allocation or a malformed
  key is reported as an error.
- A verification function returns non-zero for a signature that is not valid, whatever the
  reason.
- The decryption functions of `nc_aead` and wGCM check the tag before anything is decrypted.
  If the tag does not match, they return non-zero and zero the plaintext buffer.
- Input and output buffers must not overlap unless the header of the scheme says so.
- Some schemes need a large stack or heap: MAYO-5 needs a thread stack of at least 512 KB,
  HQC-5 about 210 KB, and SDitH and FAEST allocate up to 4 MB and 13 MB per signature. The
  page of each scheme gives the numbers.

#### Randomness

Randomness comes from the operating system through `nc_randombytes()`: `BCryptGenRandom` on
Windows, `getrandom` on Linux, `arc4random_buf` on macOS and the BSDs.
`nc_randombytes_set_hook()` replaces it for the whole process, for example with a hardware
generator; the replacement must be thread-safe. The tests use the same hook to install the
NIST CTR_DRBG of the known-answer files.

#### CPU features

Code that uses instruction-set extensions (today: AES-GCM and AES key wrap in `nc_aead`, and
ML-KEM in `nc_mlkem` with everything built on it, ML-DSA, and SHA-224 / SHA-256 in `nc_hash`) is chosen at run time. One module of the library asks the processor and the operating system
once per process which extensions exist and may be used: CPUID and XGETBV on x86-64 (AVX and
AVX2 only if the operating system saves the YMM registers), `getauxval` on Linux,
`sysctlbyname` on macOS and `IsProcessorFeaturePresent` on Windows for AArch64. On a machine
without an extension, with a compiler other than GCC or clang, or where the system offers no
documented way to ask, the portable code runs.

```c
char features[256];
nc_cpu_features(features, sizeof features);   /* "sse2 ssse3 sse4_1 aes pclmulqdq avx avx2 ..." */
```

`nc_cpu_features()` reports what the library found and may use in this process, for logs and
bug reports (Python: `backend.info()["cpu_features"]`). The names are the flag names of Linux
`/proc/cpuinfo`, on every operating system:

| Architecture | Names |
|---|---|
| x86-64 | `sse2` `ssse3` `sse4_1` `aes` `pclmulqdq` `avx` `avx2` `bmi1` `bmi2` `adx` `sha_ni` `vaes` `vpclmulqdq` `rdrand` `rdseed` `popcnt` |
| AArch64 | `asimd` `aes` `pmull` `sha2` `sha512` `sha3` `dit` |

A name in the list means the library may use the feature; whether a scheme has code for it is
a property of the scheme. AVX-512 is not detected and not used.

**Switching features off: `NC_CPU_DISABLE`.** The environment variable removes features from
that list, for testing and for installations that must not use a certain instruction set:

```sh
NC_CPU_DISABLE=aes ./app            # AES-GCM and AES key wrap run the portable code
NC_CPU_DISABLE=avx2,asimd ./app     # ML-KEM (and the hybrids, HPKE, nc_keys) run the portable build
NC_CPU_DISABLE=sha_ni,sha2 ./app    # SHA-224 / SHA-256 (and HMAC, HKDF, SLH-DSA-SHA2 with them) run the portable code
NC_CPU_DISABLE=avx2,sha_ni ./app    # several features
NC_CPU_DISABLE=all ./app            # portable code only
```

- The value is a list of the names above, separated by commas; case and surrounding spaces do
  not matter. `all` means every feature. A name of the other architecture is accepted and has
  no effect, so one setting works on x86-64 and AArch64 machines.
- Removing a feature removes what builds on it: `aes` also removes `vaes`, `avx` also removes
  `avx2`, `vaes` and `vpclmulqdq`, `asimd` removes every AArch64 feature except `dit`.
- **It can only remove.** No value makes the library use an instruction the machine does not
  report. What it selects is the portable constant-time code that every platform has as its
  fallback, at lower speed.
- **It cannot remove `dit`.** Data-independent timing is a protection, not an acceleration,
  and an environment variable must not be able to switch a protection off. Where `dit` is
  reported, every public function of the library runs with the bit set and gives the caller
  its own value back (`src/common/nc_dit.h`).
- **A value that is not understood switches everything off.** A misspelt or unknown name
  (which includes `dit` and names that only a newer version knows) or a value longer than 255
  characters removes every feature the variable may remove. The library cannot report an error
  from there; this way a typing error costs speed and never leaves switched on what was meant
  to be off. Check the result with `nc_cpu_features()`.
- It is read once, at the first use of the library in a process; changing it later has no
  effect. An empty value is the same as no variable.
- It is ignored in a process that runs with more privileges than its caller: set-user-ID,
  set-group-ID or file capabilities on Linux (`AT_SECURE`), `issetugid()` on macOS and the
  BSDs. An unprivileged user can therefore not choose the implementation a privileged program
  runs there. Windows has no such mode and no way to ask; the variable is always read on
  Windows.
- A library built with `-DNC_CPU_ENV=OFF` does not read the variable at all. Use it where
  privileged processes get their environment from a less privileged party in a way the
  operating system does not flag (an elevated process or a service on Windows, a wrapper that
  passes the caller's environment on).
- Whoever controls the environment of a process controls much more than this (the loader
  path, for one); the variable adds no capability that such a party does not have. What it
  can cost is speed, and, on a processor whose multiply instruction is not constant-time, the
  protection that hardware AES gives against that (the portable GHASH multiplies, see
  [Security notes](#security-notes)).
- FAEST is covered: its accelerated code (AES-NI, AVX2 and PCLMULQDQ on x86-64, ARMv8 AES
  and NEON on AArch64) is selected through the same module. Without AES instructions FAEST
  falls back to a C AES that is slower by two orders of magnitude (on Windows to the AES of
  the operating system), so `NC_CPU_DISABLE=aes` or `all` costs FAEST far more than it costs
  AES-GCM. The Rust port and
  the pure-Python code have no accelerated code and do not read the variable.

#### Tests

```sh
ctest --test-dir build --output-on-failure
```

One test program per scheme, in `tests/test_<scheme>.c`, with the vectors in `tests/kat/`.
The full run takes about 15 minutes. What each test checks against is in [Tests](#tests).

#### Security statement

- **Timing was measured.** The C library is the code that the Valgrind checks, the marking
  audit, the review and the dudect measurements of
  [Timing side-channel checks](#timing-side-channel-checks) are about. The exception is
  SQIsign key generation and signing, which are not constant-time.
- `nc_memzero()` wipes secrets in a way the compiler cannot remove.
- The library shares no mutable state between threads, so different threads can use it at the
  same time.
- `nc_aead` uses hardware AES where the processor has it, `nc_mlkem` upstream's
  AVX2 or Neon assembly, and `nc_hash` the SHA-256 instructions (also for the SHA2 sets of
  SLH-DSA), all chosen at run time;
  everything else except FAEST and ML-DSA is portable C (see [Security notes](#security-notes)).
  `NC_CPU_DISABLE=aes`, `NC_CPU_DISABLE=avx2,asimd` and `NC_CPU_DISABLE=sha_ni,sha2`
  in the environment select the portable code at run time (see [CPU features](#cpu-features)).
- The measurements were made with GCC and clang builds; the compiler of the release binaries
  was measured once and less thoroughly (see [`LIMITATIONS.md`](LIMITATIONS.md), section
  "Release binaries"). There has been no independent external audit. Everything else is in
  [Security notes](#security-notes) and [`LIMITATIONS.md`](LIMITATIONS.md).

### Rust

#### Get and build it

The crates are not published on crates.io (`publish = false`); use them as path dependencies
on a checkout of this repository, one crate per scheme, named `nc_<scheme>` like the C
library:

```toml
[dependencies]
nc_common = { path = "libnewciphers/src_rust/nc_common" }
nc_mlkem  = { path = "libnewciphers/src_rust/nc_mlkem" }
nc_aead   = { path = "libnewciphers/src_rust/nc_aead" }
nc_mldsa  = { path = "libnewciphers/src_rust/nc_mldsa" }
```

- **Rust version.** `cargo +1.83 check --workspace --all-targets` in `src_rust` succeeds.
  Rust 1.78 is refused: `nc_ecdh`, `nc_hybrid` and `nc_x25519` declare
  `rust-version = "1.83"`. The other crates and the workspace declare no minimum. Edition
  2021. The rustls integration needs more, see [TLS integrations](#tls-integrations).
- **Dependencies.** Every crate depends on `nc_common` and, where the C code does, on other
  crates of the workspace. The only third-party crate is `getrandom`.
- **Features.** `nc_keys`: `mlkem`, `mldsa`, `slhdsa` (import checks) and `envelope` (wrapped
  keys, key hierarchy, re-wrap). `nc_aead`: `ghash-bitwise`. `nc_qruov`: `spec-compat`.
- **Windows with MinGW and a non-ASCII path.** The workspace sets `codegen-units = 1`,
  because the MinGW linker otherwise fails when the repository lives under a path with
  non-ASCII characters. The example below was built from a checkout under such a path, as a
  project of its own with its target directory on an ASCII path.
- The tests read their vectors from `tests/kat/` and some reference values from the C test
  sources, so they need the whole repository. Using the crates does not.

#### Example

```rust
use nc_aead::{aead_aes_gcm_open, aead_aes_gcm_seal, aead_random_nonce, AES_GCM_KEYBYTES};
use nc_common::{randombytes, NcError};
use nc_mldsa::mldsa_87;
use nc_mlkem::mlkem_1024;

fn main() -> Result<(), NcError> {
    let (msg, aad) = (b"hello", b"header");

    // 1. ML-KEM-1024: the receiver makes a key pair, both sides get the same 32 bytes
    let (kem_pk, kem_sk) = mlkem_1024::keypair()?;
    let (ct, ss_sender) = mlkem_1024::encaps(&kem_pk)?;
    let ss_receiver = mlkem_1024::decaps(&ct, &kem_sk)?;
    assert_eq!(ss_sender, ss_receiver);

    // 2. AES-256-GCM: seal returns ciphertext || 16-byte tag, open checks the tag first
    let mut key = [0u8; AES_GCM_KEYBYTES];
    randombytes(&mut key)?;
    let nonce = aead_random_nonce()?; // never reuse a nonce with a key
    let sealed = aead_aes_gcm_seal(&key, &nonce, aad, msg)?;
    let opened = aead_aes_gcm_open(&key, &nonce, aad, &sealed)?; // Err: forged or damaged
    assert_eq!(opened, msg);

    // 3. ML-DSA-87: detached signature
    let (sig_pk, sig_sk) = mldsa_87::keypair()?;
    let sig = mldsa_87::sign(msg, &sig_sk)?;
    if !mldsa_87::verify(&sig, msg, &sig_pk) {
        return Err(NcError::VerificationFailed); // signature is not valid
    }
    Ok(())
}
```

#### Errors

- Functions that can fail return `Result<_, nc_common::NcError>`. The variants are `Rng`,
  `InvalidLength`, `InvalidInput`, `VerificationFailed`, `Unsupported` and `Internal`.
  `nc_hpke` has its own error type, `HpkeError`.
- `verify` returns `bool`: `false` for a signature that is not valid, whatever the reason.
- A failed tag check is `Err(NcError::VerificationFailed)`; the output buffer of the
  in-place forms is zeroed.
- If memory allocation fails, Rust aborts the process, where the C library returns an error.
- Some functions panic on misuse instead of returning an error, for example block functions
  called with a length that is not a multiple of the block size. They are documented, and
  variants that return an error exist.

#### Randomness

`nc_common::randombytes` uses the operating system, through `getrandom`. Two things can
replace it: `set_global_randombytes` installs a generator for the whole process (for example
a hardware generator; it must be `Send + Sync`), and `set_randombytes_try_hook` installs one
for the current thread, which is what the tests use. Both can report failure. When the
generator fails, every scheme returns `Err(NcError::Rng)`, and every crate has a test for
this.

#### Tests

```sh
cd src_rust
cargo test --release                 # the whole workspace
cargo test --release -p nc_mlkem     # one crate
```

Always test with `--release`: several schemes run large vector sets that are slow in debug
builds. The tests of each crate are in `src_rust/nc_<scheme>/tests/kat.rs` and reproduce the
same vectors as the C tests. The FAEST tests that run all 100 official records per parameter
set are ignored by default (`cargo test -- --ignored`), and `NC_FULL_KAT=1` makes several
crates run every official vector.

#### Security statement

- **Timing was not measured; part of the machine code is analysed with BINSEC.** Every
  crate is built with `#![forbid(unsafe_code)]` and keeps the constant-time structure of the
  C code (no branches or table indices that depend on secrets, masks instead of `if`, the
  same markings), but the port has **not** been checked with Valgrind or dudect. BINSEC
  analyses the machine code of `nc_mldsa`, `nc_mlkem`, `nc_slhdsa`, `nc_hqc` (by
  components), `nc_aead` (ChaCha20-Poly1305, AES-256-GCM), `nc_ascon`, `nc_kdf`,
  `nc_rijndael256`, `nc_x25519`, `nc_hybrid` (X-Wing) and `nc_hpke` on x86-64 and aarch64
  Linux, for the analysed entry points (`docs/CT_EVIDENCE.md`, sections 14 and 15); its first
  finding, a branch on a secret in `decompose` of ML-DSA, is fixed. For the other crates what
  the compiler makes of the code is unknown.
- **Wiping is best-effort.** Safe Rust has no volatile writes, so wiping relies on
  `std::hint::black_box`. Keys and shared secrets returned as `Vec` or array are the caller's
  to wipe.
- **No hardware AES.** AES-GCM and AES key wrap always run the portable code: the hardware
  instructions are reachable only through `unsafe`, which the port forbids.
- SQIsign is not constant-time in the C library either. The rest is in
  [`LIMITATIONS.md`](LIMITATIONS.md), section "Rust port".

### Python

#### Get and build it

No installation is needed: run Python from `src_python`, or add that directory to
`PYTHONPATH`. `pip install .` also works. The package is one API over two backends:

| Backend | What runs | Use it for |
|---|---|---|
| `native` (default) | The C library, loaded as the shared library `newciphers_native` through `ctypes`. An operation that exists only in the pure port is refused | Real keys |
| `native+reference` | The C library; the few operations that exist only in the pure port run in Python, with a warning | Running the test suites |
| `pure` | The pure-Python port | Study, testing, interoperability checks |

The `native` backend needs the shared library, built once from this repository (CMake 3.19 or
newer, Ninja or Make, GCC or clang; MinGW-w64 GCC on Windows):

```sh
cd src_python
python native/build.py --build-dir /some/build/dir --install    # builds the shared library once
python -c "from newciphers import backend; backend.require_native(); print(backend.info())"
```

- **Where the library is looked for.** In exactly two places, by absolute path: the file
  named by the environment variable `NEWCIPHERS_NATIVE_LIB`, and `newciphers/_native/lib/`,
  where `build.py --install` copies it. Nothing is searched on `PATH` and nothing is
  downloaded.
- **No silent fall-back.** `native` fails closed: if the shared library is missing or was
  built from other headers, every operation raises an error. Pure Python runs only when you
  select it by name (`NEWCIPHERS_BACKEND=pure` or `backend.select("pure")`).
- **The binding is generated from the C headers** and checked by the C compiler and by a hash
  at load time, so a wrong prototype or buffer size stops the build or the import. It binds
  all 807 functions of the scheme headers and the four of `nc_common.h`, 811 in all.
- **On Windows** use a build directory with a plain ASCII path outside OneDrive.
- The tests read their vectors from `tests/kat/`, so they need the whole repository.

#### Example

```python
from newciphers.common import NcError, randombytes
from newciphers.mlkem import mlkem_1024
from newciphers.aead import aead_aes_gcm_seal, aead_aes_gcm_open, aead_random_nonce
from newciphers.mldsa import mldsa_87

msg, aad = b"hello", b"header"

# 1. ML-KEM-1024: the receiver makes a key pair, both sides get the same 32 bytes
kem_pk, kem_sk = mlkem_1024.keypair()
ct, ss_sender = mlkem_1024.encaps(kem_pk)
ss_receiver = mlkem_1024.decaps(ct, kem_sk)
assert ss_sender == ss_receiver

# 2. AES-256-GCM: seal returns ciphertext || 16-byte tag, open checks the tag first
key = randombytes(32)
nonce = aead_random_nonce()                     # never reuse a nonce with a key
sealed = aead_aes_gcm_seal(key, nonce, aad, msg)
try:
    opened = aead_aes_gcm_open(key, nonce, aad, sealed)
except NcError:
    raise SystemExit("forged or damaged")       # no plaintext is returned
assert opened == msg

# 3. ML-DSA-87: detached signature
sig_pk, sig_sk = mldsa_87.keypair()
sig = mldsa_87.sign(msg, sig_sk)
if not mldsa_87.verify(sig, msg, sig_pk):
    raise SystemExit("signature is not valid")
```

The code is the same for both backends. Without the shared library it runs with
`NEWCIPHERS_BACKEND=pure` in the environment.

#### Errors

- Bad input and a failed tag or integrity check raise `newciphers.common.NcError`. The HPKE
  and key-management packages raise `HpkeError` and `KeysError`, which carry the error code
  of the C library in `.code`.
- `verify` returns `bool`: `False` for a signature that is not valid, whatever the reason.
- A missing or mismatching shared library raises `BackendUnavailableError`, and an operation
  that exists only in the pure port raises `ReferenceOnlyError` in the mode `native`. Both
  derive from `RuntimeError`, not from `NcError`, so code that catches `NcError` for bad
  input cannot swallow them.
- For an argument of the wrong type the native backend always raises `NcError`; several pure
  ports raise `TypeError` or accept an integer.

#### Randomness

With the `native` backend random bytes come from the operating-system generator of the C
library and never pass through Python. With the `pure` backend `newciphers.common.randombytes`
uses `secrets.token_bytes`. `set_randombytes_hook(fn)` replaces the generator of both
backends for the whole process; it is a test facility: while it is installed, the C library
fetches its random bytes from Python.

#### Tests

```sh
cd src_python
NEWCIPHERS_BACKEND=native+reference python -m unittest discover -s tests   # about 5 minutes
NEWCIPHERS_BACKEND=pure python -m unittest discover -s tests               # about 20 minutes
python -m unittest tests.test_native_backend                               # the strict default mode
```

One test file per scheme, `src_python/tests/test_<scheme>.py`, plus `test_native_backend.py`
and `test_native_cross.py` for the native backend and its comparison with the pure port. Pure
Python is slow, so long vector sets are cut to their first vectors unless `NC_FULL_KAT=1` is
set. The results of the last runs are in [`LIMITATIONS.md`](LIMITATIONS.md).

#### Security statement

Pure Python cannot hide secret keys from timing attacks, and no change to Python code can fix
that: integer arithmetic takes a time that depends on the value, every intermediate value is
a new object, and objects that held a key cannot be wiped. The package therefore does what
established Python cryptography libraries do. The secret-dependent work runs in the C library.

- **`pure` is not constant-time.** It is for study, testing and interoperability checks, not
  for protecting secrets.
- **`native` is the C code.** It is exactly as constant-time as the C library. SQIsign key
  generation and signing are not.
- **Keys in Python objects cannot be wiped.** Keys, shared secrets and plaintexts come back
  as immutable Python `bytes`. They cannot be wiped and are not locked in memory.
- **What was built and run.** The binding was developed and tested on Windows with MinGW-w64
  GCC 13.2. The release tooling built `newciphers_native` for linux-x86_64 and ran both
  native test suites there, ran them on Windows with the cross-built DLL, and cross-built the
  library for the other four platforms, all on an earlier tree of 2026-12-19 (before the
  default suite of `nc_keys` changed and before P-521 was removed). The Valgrind check has
  not been run through the Python binding.
- The rest is in [`LIMITATIONS.md`](LIMITATIONS.md), section "Python package".

### Function families in the three languages

Every scheme has a page per language with the full list of functions, the limits and the
rules it leaves to the caller: `src/<scheme>/README.md`, `src_rust/nc_<scheme>/README.md` and
`src_python/newciphers/<scheme>/README.md`.

| What | C (`include/nc_<scheme>.h`) | Rust (crate `nc_<scheme>`) | Python (package `newciphers.<scheme>`) |
|---|---|---|---|
| KEMs: ML-KEM, HQC | `nc_mlkem_768_keypair` / `_encaps` / `_decaps`; `nc_hqc_1_*` (also `_3_`, `_5_`) | `nc_mlkem::mlkem_768::{keypair, encaps, decaps}`; `nc_hqc::hqc_1` | `mlkem.mlkem_768.keypair()` / `.encaps()` / `.decaps()`; `hqc.hqc_1` |
| Signatures: ML-DSA, SLH-DSA and all round-3 candidates | `nc_<scheme>_<set>_{keypair,sign,verify}`, for example `nc_mldsa_65_sign`, `nc_slhdsa_sha2_128f_sign` | `nc_mldsa::mldsa_65::{keypair, sign, verify}`, `nc_slhdsa::sha2_128f::sign` | `mldsa.mldsa_65.keypair()` / `.sign()` / `.verify()`, `slhdsa.sha2_128f.sign()` |
| Ascon | `nc_ascon_aead128_encrypt` / `_decrypt`, `nc_ascon_hash256`, `nc_ascon_xof128`, `nc_ascon_cxof128` | `nc_ascon::ascon_aead128_encrypt`, ...; incremental `AsconHash256`, `AsconXof128`, `AsconCxof128` | `ascon.ascon_aead128_encrypt`, ...; the same three classes |
| wGCM | `nc_wgcm_encrypt` / `_decrypt`, `nc_wgcm_ivgen_*` | `nc_wgcm::wgcm_encrypt`, `wgcm_decrypt`, `IvGen` | `wgcm.wgcm_encrypt`, `wgcm_decrypt`, `WgcmIvgen` |
| Accordion | `nc_accordion_hctr2_aes256_encrypt` / `_decrypt`, ... | `nc_accordion::accordion_hctr2_aes256_encrypt`, ... | `accordion.accordion_hctr2_aes256_encrypt`, ... |
| Hashes | One-shot `nc_hash_sha256`, `nc_hash_sha384`, `nc_hash_sha3_256`, `nc_hash_shake256`, ...; by identifier `nc_hash_digest`, `nc_hash_xof`; incremental `nc_hash_init` / `_update` / `_final` / `_squeeze` | `nc_hash::hash_sha256`, ..., `hash_digest`, `hash_xof`; incremental `Hash` | `hash.hash_sha256`, ..., `hash_digest`, `hash_xof`; incremental `Hash` |
| HMAC, HKDF | `nc_kdf_hmac`, `nc_kdf_hmac_verify` and the incremental forms; `nc_kdf_hkdf_extract`, `nc_kdf_hkdf_expand`, `nc_kdf_hkdf` | `nc_kdf::kdf_hmac`, `kdf_hmac_verify`, `Hmac`; `kdf_hkdf_extract`, `kdf_hkdf_expand`, `kdf_hkdf` | `kdf.kdf_hmac`, `kdf_hmac_verify`, `Hmac`; `kdf_hkdf_extract`, `kdf_hkdf_expand`, `kdf_hkdf` |
| AES-GCM, ChaCha20-Poly1305, AES key wrap | `nc_aead_aes_gcm_encrypt` / `_decrypt` / `_seal` / `_open`, `nc_aead_chacha20_poly1305_*`, `nc_aead_aes_kw_*`, `nc_aead_aes_kwp_*`, `nc_aead_noncegen_*` | `nc_aead::aead_aes_gcm_seal`, `aead_chacha20_poly1305_seal`, `aead_aes_kw_wrap`, `aead_aes_kwp_wrap`, ...; `NonceGen` | `aead.aead_aes_gcm_seal`, `aead_chacha20_poly1305_seal`, `aead_aes_kw_wrap`, `aead_aes_kwp_wrap`, ...; `AeadNoncegen` |
| X25519 | `nc_x25519_keypair`, `nc_x25519_shared_secret` (with the all-zero check), `nc_x25519_shared_secret_raw` | Without the prefix: `nc_x25519::keypair`, `shared_secret`, `shared_secret_raw` | `x25519.x25519_keypair`, `x25519_shared_secret`, `x25519_shared_secret_raw` |
| ECDH | `nc_ecdh_<curve>_keypair`, `_shared_secret`, `_validate_public` for `p256` and `p384` | `nc_ecdh::p256::{keypair, shared_secret, validate_public}`, also `p384` | `ecdh.p256.keypair()` / `.shared_secret()` / `.validate_public()`, also `p384` |
| Hybrids | KEM shape `keypair` / `encaps` / `decaps` for `nc_hybrid_xwing_*`, `nc_hybrid_x25519mlkem768_*`, `nc_hybrid_secp256r1mlkem768_*`, `nc_hybrid_secp384r1mlkem1024_*` | Modules `nc_hybrid::xwing`, `x25519mlkem768`, `secp256r1mlkem768`, `secp384r1mlkem1024` | Objects `hybrid.xwing`, `x25519mlkem768`, `secp256r1mlkem768`, `secp384r1mlkem1024` |
| HPKE | Single-shot `nc_hpke_seal` / `nc_hpke_open`; contexts `nc_hpke_setup_sender` / `_receiver`, `nc_hpke_context_seal` / `_open` / `_export` | Without the prefix: `nc_hpke::seal`, `open`, `setup_sender`, `setup_receiver`; the type `Context` with `seal`, `open`, `export` | `hpke.hpke_seal`, `hpke_open`, `hpke_setup_sender`, `hpke_setup_receiver`; the class `HpkeContext`. A suite is a tuple |
| Key encodings and key management | `nc_keys_spki_*`, `nc_keys_pkcs8_*`, `nc_keys_pem_*`, `nc_keys_raw_*`; `nc_keys_wrap`, `nc_keys_unwrap`, `nc_keys_rewrap`, `nc_keys_derive` | `nc_keys::spki_encode`, `pkcs8_encode`, `raw_encode`, ...; modules `pem`, `envelope` (`wrap`, `unwrap`, `rewrap`), `hierarchy` (`derive`) | `keys.spki_encode`, `pkcs8_encode`, `raw_encode`, ...; modules `keys.pem`, `keys.envelope` (`wrap`, `unwrap`, `rewrap`), `keys.hierarchy` (`derive`) |

Read first, before using one of the classical libraries: `src/aead/README.md`, section
"Nonces: read this"; `src/hybrid/README.md`, section "Two different things"; and the pages
`src/hash/README.md`, `src/kdf/README.md`, `src/x25519/README.md`, `src/ecdh/README.md`,
`src/hpke/README.md` and `src/keys/README.md`. These libraries follow the same rules as the
schemes (one header, `0` on success, no global state).

Three rules that are easy to get wrong, in every language:

- **Never reuse a nonce with the same key** in AES-GCM or ChaCha20-Poly1305. The encrypt
  functions are stateless and cannot detect it; use `nc_aead_noncegen_*` (one generator per
  key) or an HPKE context, which counts for you.
- **The shared secret of X25519, of ECDH and of the three TLS groups is not a key.** Feed it
  into a KDF. The concatenated secret of the TLS groups belongs only in the TLS 1.3 key
  schedule. For general use take X-Wing or HPKE, whose output is a key.
- **X25519 and ECDH alone are not post-quantum.** They are in the library as the classical
  half of the hybrids and as the DHKEMs of plain HPKE; no default uses them alone.

### More than the three operations

The examples below are in C; the Rust and Python names follow from the table above.

#### Key exchange (KEM): ML-KEM, HQC

HQC works the same way as ML-KEM in the example: `nc_hqc_1_keypair`, `nc_hqc_1_encaps`,
`nc_hqc_1_decaps` (also `_3_` and `_5_`).

#### Signatures: ML-DSA, SLH-DSA and all round-3 candidates

Every signature scheme follows the same pattern, `nc_<scheme>_<set>_{keypair,sign,verify}`.
For example `nc_mayo_mayo_1_sign`, `nc_faest_128f_sign`, `nc_slhdsa_sha2_128f_sign`,
`nc_sqisign_lvl1_sign`. The header of each scheme lists its parameter sets.

The standards define more than the basic pattern, and the headers expose it:

| Scheme | Additional functions |
|---|---|
| ML-KEM | Key generation and encapsulation from a seed (`_keypair_derand`, `_encaps_derand`), for seed-based key storage |
| ML-DSA | Context strings, deterministic signing, pre-hash signing (HashML-DSA, the caller passes the digest), external mu, `_pk_from_sk` to validate a secret key. Every signing function refuses a secret key whose s1 or s2 has a coefficient outside [-eta, eta] |
| SLH-DSA | Context strings, deterministic signing, pre-hash signing with 12 hash functions |
| FAEST | `_sign_with_randomness`, `_validate_keypair` for imported keys |

#### Authenticated encryption: Ascon, wGCM

```c
#include "nc_wgcm.h"

uint8_t key[NC_WGCM_KEYBYTES];       /* 32 bytes                         */
uint8_t nonce[NC_WGCM_NONCEBYTES];   /* 24 bytes, never reuse with a key */
uint8_t tag[32];                     /* tag length 16, 24 or 32 bytes    */

nc_wgcm_encrypt(key, sizeof key, nonce, sizeof nonce,
                aad, aadlen, plaintext, len, ciphertext, tag, sizeof tag);

if (nc_wgcm_decrypt(key, sizeof key, nonce, sizeof nonce,
                    aad, aadlen, ciphertext, len, plaintext, tag, sizeof tag) != 0) {
    /* forged or damaged: plaintext has been zeroed */
}
```

`nc_wgcm_ivgen_*` produces nonces safely (counter-based or random). The tag is checked before
anything is decrypted.

Ascon offers `nc_ascon_aead128_encrypt` / `_decrypt`, `nc_ascon_hash256`, `nc_ascon_xof128`
and `nc_ascon_cxof128`. For data that arrives in pieces there are incremental forms:
`nc_ascon_hash256_init` / `_update` / `_final`, and `_init` / `_absorb` / `_squeeze` for the
two XOFs. `nc_ascon_aead128_encrypt_ex` / `_decrypt_ex` add the two options of SP 800-232:
truncated tags and nonce masking with a 32-byte key.

#### Wide-block encryption: Accordion

A wide-block cipher encrypts a whole sector or record as one block, without making it longer.
The tweak is public and selects the position, for example a sector number.

```c
#include "nc_accordion.h"

uint8_t key[NC_ACCORDION_HCTR2_AES256_KEYBYTES];

nc_accordion_hctr2_aes256_encrypt(key, tweak, tweaklen, sector, encrypted, len);
nc_accordion_hctr2_aes256_decrypt(key, tweak, tweaklen, encrypted, sector, len);
```

| Mode | Functions | Security | Largest message |
|---|---|---|---|
| HCTR2 over AES-128/192/256 | `nc_accordion_hctr2_aes*_` | up to the birthday bound | 2^45 bytes |
| CHCTR2 over AES-128/256 | `nc_accordion_chctr2_aes*_` | beyond the birthday bound | 2^61 bytes |
| HCTR2 over Rijndael-256 (experimental) | `nc_accordion_hctr2_r256_` | 256-bit block | limited only by `size_t` |

Inputs must be at least one cipher block long (16 bytes, or 32 for Rijndael-256). Larger
inputs than the limit are rejected with an error.

## TLS integrations

The library does not contain a TLS stack, and that is a decision: TLS comes from the stack
that the language ecosystem already trusts, and the library plugs its cryptography into that
stack through the stack's own extension interface. Both integrations are projects of their
own in [`integrations/`](integrations/README.md); the library builds without OpenSSL and
without rustls.

| Directory | Stack | What it adds |
|---|---|---|
| [`integrations/openssl-provider/`](integrations/openssl-provider/README.md) | OpenSSL 3.0 and later (C, C++, Python's `ssl` module) | `ncprovider`, a loadable provider on the C library: ML-KEM, ML-DSA, SLH-DSA, HQC and X-Wing through the EVP API; the hybrid TLS 1.3 groups X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 (RFC 10024); ML-DSA and SLH-DSA certificates in TLS 1.3 (OpenSSL 3.2 and later; the SLH-DSA code points are those of an Internet-Draft); groups and signature algorithms also in DTLS 1.3 (OpenSSL 4.1 and later). The examples of its page use the group list `SecP384r1MLKEM1024:X25519MLKEM768` and ML-DSA-87 keys |
| [`integrations/rustls/`](integrations/rustls/README.md) | rustls 0.23.49 (pinned exactly) | `nc_rustls`, a `CryptoProvider` on the Rust port. By default it offers the three hybrid groups only, strongest first (SecP384r1MLKEM1024, X25519MLKEM768, SecP256r1MLKEM768), and the cipher suites TLS_AES_256_GCM_SHA384 and TLS_CHACHA20_POLY1305_SHA256. The classical groups and TLS_AES_128_GCM_SHA256 are implemented and exported, for explicit opt-in only. Verification of ML-DSA and SLH-DSA certificates, handshake signatures with ML-DSA keys |

Good to know:

- OpenSSL 3.5 and later negotiate X25519MLKEM768 by themselves. The provider is for running
  that key exchange and ML-DSA authentication on this library's implementation, for the
  algorithms OpenSSL does not have (HQC, X-Wing), and for OpenSSL 3.0 to 3.4.
- The stack still does the protocol and the certificate validation. With the OpenSSL
  provider it also does the symmetric cryptography; with `nc_rustls` the record protection
  runs on the Rust port, which has no hardware AES.
- **The defaults of `nc_rustls` fail closed.** A peer that has no hybrid group, or only
  TLS_AES_128_GCM_SHA256, gets no connection instead of a weaker one; the weaker choices are
  one explicit line each (`ALL_KX_GROUPS`, `ALL_CIPHER_SUITES`). The price: the first
  ClientHello of a default client carries two hybrid key shares and is 3055 bytes long, and a
  full handshake with SecP384r1MLKEM1024 costs about 7.5 to 11.9 ms of computation (client
  and server together) against 3.6 to 4.4 ms with X25519MLKEM768.
- **A rustls server does not enforce its own group order.** Among the hybrid groups rustls
  0.23.49 follows the order of the client, so a default server negotiates X25519MLKEM768 with
  a client that lists it first, as OpenSSL 3.5 does by default. That is still a hybrid, never
  a classical group. To force SecP384r1MLKEM1024, list it alone, or choose the configuration
  per ClientHello with `rustls::server::Acceptor`; the page of the integration shows both.
- With OpenSSL the application sets the group list. A list of hybrid groups only, such as
  `SecP384r1MLKEM1024:X25519MLKEM768`, fails closed in the same way; the provider does not
  change OpenSSL's own default list.
- **Authentication is post-quantum only.** The library contains no classical signature
  scheme, so `nc_rustls` alone has no RSA, ECDSA or Ed25519: it authenticates only with
  ML-DSA and SLH-DSA certificates. For today's servers combine it with another provider, as
  its page shows. The TLS test of the OpenSSL provider uses a certificate with a P-256 key
  for its handshakes; OpenSSL itself generates that key and signs with it, not this library.
- ML-DSA in the TLS 1.3 handshake follows an Internet-Draft (draft-ietf-tls-mldsa-06) and is
  provisional; the hybrid groups follow RFC 10024.
- Rust versions: the workspace `src_rust` builds with Rust 1.83. `integrations/rustls` does
  not build with 1.83, because one of its dependencies needs edition 2024; it builds with
  1.85, and its `Cargo.toml` declares `rust-version = "1.85"`. Versions between the two were
  not tried.
- Each page lists exactly which versions were tested and what was not tested. The limits are
  collected in [`LIMITATIONS.md`](LIMITATIONS.md).

## Defaults

The rule: every default and every first recommendation is the highest security category the
library has, and it fails closed. A weaker or smaller choice is always possible, but only by
naming it.

| What | Default | Good to know |
|---|---|---|
| Wrapping a key to a public key (`NC_KEYS_SUITE_DEFAULT` in C, `SUITE_DEFAULT` in Rust and Python, `default` in the key tool) | MLKEM1024-P384 (HPKE KEM 0x0051) with HKDF-SHA384 and AES-256-GCM | **Provisional:** the suite follows Internet-Drafts (`src/hpke/README.md` names them). X-Wing (X25519 with ML-KEM-768), the former default, stays available by explicit name (`NC_KEYS_SUITE_XWING`); wrapping to an X-Wing recipient key without naming it is now an error, because the public key has the wrong length. Existing containers still unwrap, because the suite is stored and authenticated in the header. A container is 545 bytes larger than with X-Wing (encapsulated key 1665 instead of 1120 bytes), and the recipient's public key has 1665 instead of 1216 bytes. For keys that must stay readable for decades the fail-safe choice is AES-256-KWP: a final standard and quantum-safe |
| Hash of the key hierarchy (`nc_keys_derive`) | SHA-384 | Pass the hash explicitly if the derived keys protect stored data. The hash is not recorded anywhere, so a later change of the default would derive different keys |
| Authenticated encryption (`nc_aead`) | AES-256-GCM with a 96-bit nonce and a 16-byte tag | AES-128, AES-192 and shorter tags (12 to 15 bytes) only by passing the length |
| Signing with ML-DSA and SLH-DSA | Hedged: fresh random bytes go into every signature | The deterministic variants are separate functions (`_deterministic`) |
| Checks of keys and inputs | Always on; there is no switch | For example the encapsulation-key and decapsulation-key checks of FIPS 203, full validation of ECDH public keys, the all-zero check of `nc_x25519_shared_secret`, the tag check before any decryption |
| Random generator | That of the operating system | A failure is an error. There is no weaker fallback |
| Python backend | `native`, the C library | No silent fallback to pure Python: without the shared library every operation raises an error |
| rustls provider (`nc_rustls::provider()`) | Hybrid groups only, strongest first (SecP384r1MLKEM1024, X25519MLKEM768, SecP256r1MLKEM768); TLS_AES_256_GCM_SHA384 and TLS_CHACHA20_POLY1305_SHA256; TLS 1.3 only | The classical groups and TLS_AES_128_GCM_SHA256 are opt-in. A rustls server follows the client's order among the hybrids, see [TLS integrations](#tls-integrations) |
| OpenSSL provider | The provider sets no group list; that is OpenSSL's and the application's | The examples of its page use `SecP384r1MLKEM1024:X25519MLKEM768` and ML-DSA-87 |

Four defaults are deliberately not the most defensive setting. Each has a reason:

| Option | Default | Why |
|---|---|---|
| `NC_MLKEM_KEYGEN_PCT`, `NC_MLDSA_KEYGEN_PCT` (pairwise consistency test after key generation) | off | The test draws extra random bytes, and the Rust and Python ports have no such test. With it on, "the same random bytes give the same keys in three languages" would no longer hold for the C library. **Recommended on** for deployments that are exposed to faults |
| `NC_AEAD_GHASH_BITWISE` (GHASH without a multiplication instruction) | off | It helps only on a processor whose multiplier takes a time that depends on its operands. Poly1305, X25519 and ECDH make the same assumption and have no such switch, so the option alone does not make the library safe there. It is also much slower: GHASH alone ran at 8 to 38 MB/s instead of 143 to 158 MB/s in the measurement of `src/aead/README.md` |
| `NC_AEAD_HWACCEL` (hardware AES, chosen at run time) | on | It meets the four conditions of `docs/CONVENTIONS.md` for an accelerated path, see [Security notes](#security-notes). The portable code stays the fallback |
| `NC_ARM_DIT` (AArch64: PSTATE.DIT set for the duration of every public function, where the system reports FEAT_DIT) | on | Data-independent timing is a protection the processor offers for the instructions the architecture lists; the library takes it where it can and restores the caller's state on return. It costs about 40 ns per call on an Apple M1 when the caller has the bit clear. Not active on Windows and wherever Linux does not report `HWCAP_DIT`; no effect on x86 (`LIMITATIONS.md`, `docs/CT_EVIDENCE.md` section 12) |
| `NC_FAEST_HWACCEL` (FAEST: hardware AES and SIMD field arithmetic, chosen at run time) | on | The same four conditions, with two stated gaps: no timing evidence on ARM, and one AVX2 path that Valgrind 3.20 cannot execute when the library is built with the release compiler (`docs/CONVENTIONS.md`, `src/faest/README.md`). Without it FAEST is slower by two orders of magnitude on every processor |
| `NC_MLKEM_NATIVE` (mlkem-native's x86_64 AVX2 / AArch64 Neon assembly, chosen at run time) | on | It meets the same four conditions, and the assembly is what upstream proves in HOL Light (`src/mlkem/README.md`). What it does not have yet: timing measurements of its own on an ARM processor. `NC_CPU_DISABLE=avx2,asimd` or `-DNC_MLKEM_NATIVE=OFF` gives the portable code, which carries all the earlier evidence |
| `NC_MLDSA_NATIVE` (mldsa-native assembly for ML-DSA, chosen at run time) | on | The same four conditions; the AArch64 half was measured on shared arm64 runners only (Valgrind and dudect, `docs/CT_EVIDENCE.md` sections 1a and 5e; `LIMITATIONS.md`). The portable code stays the fallback |
| `NC_HASH_HWACCEL` (hardware SHA-224 / SHA-256 compression, chosen at run time; also used by the SHA2 sets of SLH-DSA) | on | The same four conditions. The SHA-NI code (x86-64) cannot run under Valgrind; instead the ctest `hash_hw_disasm` audits the machine code in every C CI job and every release build (no branch, no address depends on loaded data), `slhdsa_hw_disasm` checks that SLH-DSA has no hardware compression of its own, and dudect measures both. Instruction timing itself rests on the processor (`src/hash/README.md`, `LIMITATIONS.md`). `NC_CPU_DISABLE=sha_ni,sha2` or `-DNC_HASH_HWACCEL=OFF` gives the portable code, which carries all the earlier evidence |

What the defaults do not do for you:

- **`pkcs8_decode` checks the encoding, not the key.** Whether seed, expanded key and public
  key belong together is checked by the `*_import` functions. In C they are separate
  libraries (`nc_keys_mlkem`, `nc_keys_mldsa`, `nc_keys_slhdsa`); in Rust they are cargo
  features of `nc_keys` that are off by default.
- **Unwrapping accepts every supported suite with a real AEAD,** not only the default one. A
  recipient that wants to refuse a weaker suite compares the suite of the parsed header with
  its own policy.
- **The random-generator hook exists in every build.** Hardware generators and the
  known-answer tests need it. It is not a weakness of its own: whoever can call it already
  runs code in the process.
- **No hardening compiler flags are forced,** see [Build options](#build-options).

## Build options

| Option | Default | Effect |
|---|---|---|
| `-DNC_ONLY="a;b"` | empty | Build only the listed schemes, for example `-DNC_ONLY=mlkem` |
| `-DNC_EXCLUDE="a;b"` | empty | Skip the listed schemes |
| `-DNC_BUILD_TESTS=OFF` | `ON` | Do not build the tests |
| `-DNC_BUILD_SHARED=ON` | `OFF` | Also build one shared library with all schemes (GCC and clang) |
| `-DNC_INSTALL=OFF` | `ON` | Do not create install rules (off by default as a subproject) |
| `-DNC_MLKEM_KEYGEN_PCT=ON`, `-DNC_MLDSA_KEYGEN_PCT=ON` | `OFF` | Pairwise consistency test after key generation, as FIPS 140-3 modules need it. Recommended `ON` where faults are a concern; why it is off by default: [Defaults](#defaults) |
| `-DNC_QRUOV_SPEC_COMPAT=ON` | `OFF` | QR-UOV signing exactly as specified, with its timing leak (see [Security notes](#security-notes)) |
| `-DNC_AEAD_HWACCEL=OFF` | `ON` | `nc_aead`: leave out the hardware backends for AES-GCM and AES key wrap (AES-NI with PCLMULQDQ on x86-64, ARMv8 Cryptography Extensions on AArch64; GCC and clang only). With the option on, the backend is chosen at run time, only on a processor that reports the instructions, and the binary still runs on processors without them. `OFF` gives portable code only. Why it is on by default: [Security notes](#security-notes) |
| `-DNC_MLKEM_NATIVE=OFF` | `ON` | `nc_mlkem`: leave out the native build (mlkem-native's assembly for x86_64 with AVX2, BMI2 and POPCNT, and for AArch64 with Neon; GCC and clang only). With the option on, the native build is chosen per operation at run time, only on a processor that reports every feature it needs, and the binary still runs everywhere. `OFF` gives the portable C build only. Why it is on by default: [Defaults](#defaults) and `src/mlkem/README.md` |
| `-DNC_MLDSA_NATIVE=OFF` | `ON` | ML-DSA: leave out mldsa-native's x86-64 AVX2 and AArch64 Neon assembly (GCC and clang only). With the option on, it runs only where the processor reports the features (AVX2 and POPCNT; Advanced SIMD), each operation chooses at run time, and the portable C stays the fallback. `OFF` gives portable code only. Details: `src/mldsa/README.md` |
| `-DNC_HASH_HWACCEL=OFF` | `ON` | `nc_hash`: leave out the hardware SHA-224 / SHA-256 compression (SHA-NI with SSSE3 and SSE4.1 on x86-64, the ARMv8 SHA-256 instructions on AArch64; GCC and clang only), which the SHA2 sets of SLH-DSA use as well. With the option on, each call chooses it at run time, only on a processor that reports the instructions, and the binary still runs everywhere. `OFF` gives portable code only. Details: `src/hash/README.md`, `src/slhdsa/README.md` |
| `-DNC_HASH_REQUIRE_DISASM_AUDIT=ON` | `OFF` | `nc_hash`: fail the configuration if the ctest `hash_hw_disasm` (machine-code audit of the hardware SHA-256 compression, `tools/ct/disasm_audit.py`; `slhdsa_hw_disasm` is registered with it) cannot be registered for lack of Python 3 or llvm-objdump / objdump. CI and the release build set it; without it the test is left out with a note where the tools are missing |
| `-DNC_AEAD_GHASH_BITWISE=ON` | `OFF` | `nc_aead`: portable GHASH bit by bit, without any multiplication instruction, for processors whose multiplier is not constant-time. Slower. Does not affect a hardware backend that is enabled and present. Why it is off by default: [Defaults](#defaults) |
| `-DNC_FAEST_HWACCEL=OFF` | `ON` | `nc_faest`: leave out upstream's accelerated code (AES-NI and AVX2 on x86-64, ARMv8 AES and NEON on AArch64; GCC and clang only). With the option on, the code is chosen at run time and the binary still runs on processors without the instructions. `OFF` gives the portable code only, which is slower by two orders of magnitude where it has to use the C AES. See `src/faest/README.md`, "Backends" |
| `-DNC_FAEST_VAES=ON` | `OFF` | `nc_faest`: also build upstream's 256-bit VAES code for x86-64. Off because it has no constant-time evidence: Valgrind 3.20 cannot execute it (`src/faest/README.md`) |
| `-DNC_CPU_ENV=OFF` | `ON` | Do not read the environment variable `NC_CPU_DISABLE`, with which a user switches CPU features, and with them accelerated code paths, off at run time (see [CPU features](#cpu-features)). With `OFF` the library never reads its environment |
| `-DNC_PACKAGE_SUFFIX=<name>` | describes the build machine | Suffix of the archive names that `cpack` writes (`libnewciphers-<version>-<suffix>`) |
| `-DNC_CT_TESTING=ON` | `OFF` | Build the timing-check tools (Linux with Valgrind) |
| `-DNC_CT_MODE=normal\|strict\|audit` | `normal` | Mode of the timing check |
| `-DNC_WERROR=ON` | `OFF` | Compiler warnings are errors (`-Werror`, GCC and clang only) for the C and assembly sources of this tree, as in the CI workflow (`docs/CI.md`). Off by default because a newer compiler can warn about correct code. Adds no warning option and does not change the generated code |

The build forces no warning, optimisation or hardening flags. Flags such as
`-D_FORTIFY_SOURCE=2` or `-fstack-protector-strong` are passed through `CMAKE_C_FLAGS` and
then apply to every target. They are not set by default because the timing evidence was
measured without them: a build with such flags is a build that was not measured.

## Tests

`ctest` runs one test program per scheme. Each one checks the implementation against known
answers and then runs round-trip and tamper tests.

| Scheme | Checked against |
|---|---|
| ML-KEM, ML-DSA | NIST ACVP vectors; Project Wycheproof (1725 tests for ML-KEM, 1138 for ML-DSA: key generation from the seed, encapsulation and decapsulation, signing and verification, invalid keys, ciphertexts and signatures, context strings; see `tests/kat/mlkem/README.md` and `tests/kat/mldsa/README.md` for what each language runs). ML-DSA also: the signing masks recovered from signatures are checked for reuse and for the low-entropy patterns of two known bug classes (C, Rust, Python), and key generation, signing and verification run on a small fixed stack (C, Rust) |
| SLH-DSA | NIST ACVP vectors |
| HQC, FAEST, MAYO, UOV, QR-UOV, SNOVA, MQOM, SDitH, SQIsign | Official known-answer tests of the submissions, reproduced with the NIST CTR_DRBG |
| FrodoKEM | The upstream KAT files of PQCrypto-LWEKE v1.1 (all six sets, 100 vectors each through the SHA-256 of the regenerated file, 2 per set field by field), reproduced with the NIST CTR_DRBG; implicit rejection checked against F(ct \|\| s) |
| Classic McEliece | The official round-4 known answers (10 per set, all ten sets), reproduced with the NIST CTR_DRBG and compared with digests of the official files (`tests/kat/mceliece/README.md`) |
| Ascon | Official ascon-c vectors; Project Wycheproof (252 Ascon-AEAD128 tests); NIST ACVP sample sets (the 17 of 420 tests with whole-byte lengths; the others give lengths in bits and are counted as not applicable; `tests/kat/ascon/README.md`) |
| Accordion, HCTR2 over AES | Google's HCTR2 vectors |
| Accordion, CHCTR2 | Three third-party vectors (hctr2-rs) plus vectors from an independent model written for this library |
| Accordion, HCTR2 over Rijndael-256 | Vectors from an independent model written for this library only. No specification exists |
| Rijndael-256 | One published third-party vector plus 576 vectors from an independent reference |
| wGCM | Vectors from an independent model, plus published hash-level vectors for two profiles. **No NIST vectors exist yet** |
| SHA-2, SHA-3, SHAKE | NIST CAVP files, including the Monte Carlo tests |
| HMAC, HKDF | RFC 4231, NIST CAVP, RFC 5869, Project Wycheproof |
| AES-GCM, AES key wrap | NIST CAVP, the McGrew-Viega test cases, RFC 3394, RFC 5649, Project Wycheproof |
| ChaCha20-Poly1305 | RFC 8439, Project Wycheproof |
| X25519 | RFC 7748, Project Wycheproof |
| ECDH P-256, P-384 | NIST CAVP (ECC CDH primitive, key pairs, public-key validation), RFC 5903, Project Wycheproof |
| X-Wing | The three vectors of the Internet-Draft; the 25 NIST ACVP keyGen tests. The ACVP encapDecap set is not used: its expected values contradict FIPS 203 and the draft (`tests/kat/hybrid/README.md`) |
| Hybrid TLS groups | RFC 10024 has no test vectors: 36 samples exchanged with OpenSSL 3.5 in both directions |
| HPKE | The official RFC 9180 vectors of the KEMs the library has (DHKEM over P-256 and X25519; the official set has none for P-384); for the provisional part the 12 vectors of draft-ietf-hpke-pq-05 that do not need X448, and the TurboSHAKE vectors of RFC 9861; Project Wycheproof (367 tests in 12 files: base mode with DHKEM(X25519) and ML-KEM-512/768/1024, invalid keys and enc, modified ciphertexts, message sequences; `tests/kat/hpke/README.md`) |
| Key encodings | The example keys of RFC 9935, RFC 9881, RFC 9909 and RFC 8410 (its Ed25519 examples as keys that must be refused as unsupported), and keys written by OpenSSL 3.5 |
| Wrapped-key container, key hierarchy | Self-generated vectors only (the three languages agree); AES-256-KWP itself against NIST CAVP. **No other implementation of the container exists** |

Further tests:

- `common` tests the random generator interface and the secure wipe.
- `cpu` tests the CPU feature detection and prints what it found on the machine it runs on:
  consistency of the detected set, first use from eight threads at once, the parser of
  `NC_CPU_DISABLE`, the test mask and `nc_cpu_features()`. `cpu_env_list` and
  `cpu_env_invalid` run it with the variable set to a list and to a value that is not
  understood. `aead_cpu_env` runs the complete `nc_aead` test with `NC_CPU_DISABLE=aes`: the
  automatic selection must then be the portable code. It cannot test a processor that really
  lacks a feature.
- `all_link` links every scheme and every library above into one program, uses each of them,
  and checks that key generation and encapsulation report a failing random generator as an
  error. With
  `-DNC_BUILD_SHARED=ON`, `all_link_shared` and `common_shared` run the same programs against
  the shared library alone.
- `mlkem` runs every ML-KEM vector and the round-trip tests on each build the machine can run
  (mlkem-native's assembly where the processor has AVX2 or Neon, then the portable C build with
  those features masked), compares the two builds on pseudo-random inputs byte for byte, and
  compares the machine code of every assembly kernel in the program with the bytes that
  upstream's HOL Light proofs are about. `mlkem_cpu_env` runs it with
  `NC_CPU_DISABLE=avx2,asimd`; `mlkem_bench` prints the running times of both builds.
- `aead_bitwise`, `x25519_fe32` and `ecdh_fe32` run the complete tests of those libraries a
  second time on the alternative code path: bit-by-bit GHASH without a hardware backend, and
  the 32-bit field arithmetic.
- `accordion_caps` checks that over-long inputs are rejected. The limits are a policy taken
  from the data volumes NIST names for its accordion targets, not a technical limit.
- `qruov` tests the default leak-free signing and checks key generation against the official
  vectors; `qruov_spec_kat` reproduces the official QR-UOV signatures with the
  specification-exact build; `qruov_sampler_*` prove that the constant-time sampler gives
  the same output as the specified one.
- Signature schemes are tested with damaged and wrong-length signatures,
  and the schemes with large buffers run once on a small thread stack.
- `NC_FULL_KAT=1` in the environment makes several tests run every official vector instead
  of the first ones.

The test vectors are in `tests/kat/`. Tests replace the system random generator with the NIST
CTR_DRBG through `nc_randombytes_set_hook()`.

## Timing side-channel checks

Correct test vectors only show that the mathematics is right. Whether secret keys leak
through running time is a separate question, and this repository contains the tools used to
check it. The full results are in [`docs/CT_EVIDENCE.md`](docs/CT_EVIDENCE.md).

| Check | What it does | Where |
|---|---|---|
| **Valgrind** | Marks keys and random numbers as "secret" and reports every branch or memory access that depends on them | `tests/ct/ct_check.c`, `tools/ct/` |
| **Strict mode** | The same, but ignores every "this value is public" marking in the code | `-DNC_CT_MODE=strict` |
| **Marking audit** | Records every value that the code marks as public, checks that it really appears in the public output, and tests rejection decisions for key dependence | `tests/ct/ct_audit.c` |
| **Review** | Written justification for every marking. 104 sites were checked by independent reviewers; 8 values added since then carry a written argument and the mechanical checks only; the 16 sites of the eight new libraries carry a written argument and the Valgrind check in normal mode only | `docs/CT_DECLASSIFICATIONS.md`, `docs/ct_review/` |
| **dudect** | Measures real running times with fixed and random secrets and compares them statistically | `tests/ct/dudect.c` |
| **BINSEC** (Rust port only, eleven crates) | Symbolic analysis of the machine code of eleven Rust crates (ML-DSA, ML-KEM, SLH-DSA, HQC, AEAD, Ascon, KDF, Rijndael-256, X25519, X-Wing, HPKE; `docs/CT_EVIDENCE.md`, section 15 lists the crates not covered): shows, for all secret values and for the analysed entry points and binary, that no branch or memory address depends on them, or reports where one does (x86-64 and aarch64 Linux; not a required check) | `src_rust/ct_binsec/`, `.github/workflows/ct-binsec.yml` |

Run the Valgrind check on Linux:

```sh
CC=gcc tools/ct/ct_build.sh /tmp/ct       # copies and builds the library in /tmp/ct
CT_JOBS=2 tools/ct/ct_run.sh /tmp/ct      # all targets; prints a summary
```

Set `CC=clang` to test another compiler, and `NC_CT_MODE=strict` or `NC_CT_MODE=audit` for
the other modes. In audit mode, run `/tmp/ct/b/ct_audit all normal`.

Run the timing measurement on an x86-64 or arm64 machine (Linux, Windows or macOS), using
the normal build:

```sh
build/ct_dudect all normal                # levels: quick, normal, thorough, extreme
build/ct_dudect timer                     # the time source of this machine and its measured step
```

On arm64 the time source is much coarser than a time-stamp counter, and short operations are
measured in batches; `docs/CT_EVIDENCE.md`, section 5e, says what that changes. The workflow
`.github/workflows/ct-evidence.yml` runs both checks on GitHub-hosted machines: Valgrind on
linux-arm64 and linux-x86_64, the timing measurement on all six release platforms.

`ct_dudect all` exits with a non-zero code because of two ML-KEM targets whose running time
depends on *public* key data. This is expected and explained in the evidence document. In the
runs of all targets, HPKE and hybrid targets that contain an ML-KEM decapsulation with a
fresh key pair per sample are flagged as well. Their secret-only variants, which hold all
public values fixed, show nothing, and a control that varies only public key data is flagged
(section 5a of the evidence document; the expansion of a private seed cannot be isolated
this way).
`ct_audit all` prints two "KEY-DEPENDENT?" lines for SQIsign; they concern hint bytes that
are part of the public key and the signature.

**Result in short:** with GCC 12 and clang 22, Valgrind reports nothing for 54 of the 55
targets of the sixteen schemes. The exception is SQIsign signing (about 14,200 reports with
GCC, 9,550 with clang), which is known not to be constant-time. The last measurement of these
targets, on 2026-12-19, confirmed that the QR-UOV and HQC samplers no longer leak how often
the secret key made them reject or draw, and it found two unmarked result branches in FAEST's
key-pair validation.

The targets of the eight new libraries (hashes, HMAC and HKDF, AES-GCM, ChaCha20-Poly1305
and key wrap in the portable and the hardware backend, X25519, ECDH on P-256 and P-384, the
four hybrid constructions, four HPKE suites, key encodings and wrapped keys) were measured
on 2026-12-19 with GCC 12.5 and clang 22.1 in normal mode: Valgrind reports nothing for any
of them. They were 22 on that day; one of them, ECDH on P-521, has been removed together
with that curve, and the target `hpke_mlkem1024_p384` was added later. That run had two
findings, both fixed before the result above: HPKE with X25519 branched on the verdict of
the all-zero check, which depends only on the peer's public value and is now marked public
with that argument; and GCC 12 built a loop exit in AES-GCM with a
non-96-bit IV from the secret-derived counter, although the outcome depends only on the
public block count, so the loop was restructured.

After P-521 and an Ed25519 library that the tree held for a short time were removed, the
targets whose code that removal touched (`keys`, `keys_env`, `ecdh_p256`, `ecdh_p384`,
`hpke_p256`, `hpke_mlkem1024_p384`, `x25519`) were run again with GCC in normal mode:
Valgrind reports nothing for any of them. `ct_check` has 109 targets (96 after the FAEST update, 77 before it; the hardware SHA-256 and SLH-DSA targets came later) and `ct_dudect` 98.

Limits of these measurements: the strict mode and the marking audit were not run on the
new targets, and with GCC and clang the 55 older targets were not run again on the tree that
contains the new libraries. The compiler of the release binaries, zig 0.17.1, was measured
on the tree of commit `cc7e61f`: Valgrind in normal mode on all 77 targets (nothing on 76,
SQIsign as above) and dudect at the level `normal` on all 62 targets the harness had at
that commit (sixteen control targets were added afterwards, which makes 78), on the Windows and
the Linux x86-64 binary, with busy background services on the Windows machine. 54 targets
show nothing on Windows and 55 on Linux. Seven are flagged on both, all of them targets
whose public key data varies (see above); an eighth, `hpke_mlkem1024_p384_open`, is flagged
weakly on Windows only, and its secret-only variant shows nothing. GCC 13 and 15 were
measured only before the latest changes.
Valgrind covers one or two parameter sets per scheme, not all of them. The dudect timing
measurement was repeated only for the changed functions and with small sample sizes.
Testing several compilers matters: clang once turned a masked operation in the Accordion
code into a secret-dependent jump, which was found this way and fixed.

**arm64 (2026-12-20).** Both checks have now run on arm64, on GitHub-hosted machines
(shared virtual machines, not dedicated hardware). Valgrind on linux-arm64 with the release
compiler: nothing on any target but SQIsign, as on x86-64 (76 of 77 targets; 87 of 96
after the FAEST update, the other eight being x86 code that cannot run there). With
GCC 13.3 on arm64 six targets (`aead_aes_gcm`, `hqc_1`, `hqc_3`, `hqc_5`,
`sdith_cat1_fast`, `sdith_cat1_short`) have reports that GCC 13.3 on x86-64 does not have:
loops that this compiler ends by comparing two values derived from the same secret. The
number of iterations does not depend on the secret, but the check cannot see that. These
places were changed on 2026-12-22, and GCC 13.3 on arm64 now reports nothing but SQIsign,
like the other builds. The timing measurement ran on linux-arm64, macos-arm64 and
windows-arm64. The targets that vary public key data are flagged there as on x86-64. The
first runs also flagged targets that vary only a secret, on one kind of processor; control
targets whose two classes get identical input were flagged just as strongly on the same
machines, so those flags come from the measurement and not from the secret, and with a
correction of the measurement (`prime=1`) the ML-KEM targets that hold the public key data
fixed are below the threshold on all six machines (one value of 4.62 among 360 in the two
complete runs). Three observations are left unresolved, among them UOV signing on that
processor. `docs/CT_EVIDENCE.md`, sections 1a and 5e, has the numbers;
[`LIMITATIONS.md`](LIMITATIONS.md) says what is still owed.

## Security notes

- **Most of the newer schemes are not standards.** Of them, only ML-KEM, ML-DSA, SLH-DSA and
  Ascon are final. The round-3 candidates can still be changed or broken, as HAWK was (it has
  been removed).
- **The classical primitives are final, but two constructions on top of them are not.**
  X-Wing follows draft-connolly-cfrg-xwing-kem-11, and HPKE with ML-KEM or a hybrid KEM
  follows draft-ietf-hpke-pq-05 and the drafts it builds on. Both are provisional: names,
  code points and encodings can change, and data encrypted with them may not be readable by
  a later version of this library. HPKE with the DHKEMs (RFC 9180) and the three hybrid TLS
  groups (RFC 10024) are final.
- **X25519 and ECDH are not post-quantum.** Use them alone only where a classical exchange
  is what you want; they are here as the classical half of the hybrids and as the DHKEMs of
  plain HPKE, and no default uses them alone.
- **There is no classical signature scheme.** No RSA, no ECDSA, no Ed25519: signatures are
  ML-DSA, SLH-DSA and the round-3 candidates. A system that still has to verify classical
  signatures takes them from another library.
- **AES-GCM and ChaCha20-Poly1305 fail completely when a nonce repeats under one key.** The
  encrypt functions cannot detect that; uniqueness is the caller's duty unless the nonce
  generator of `nc_aead` or an HPKE context is used. The limits and who enforces them are in
  `src/aead/README.md`.
- **The wrapped-key container of `nc_keys` is a format of this library.** No independent
  implementation reads it, and its test vectors are self-generated.
- **SQIsign signing is not constant-time.** Its big-integer and quaternion code leaks through
  timing; the upstream authors say so. Treat it as not hardened against side channels.
- **QR-UOV signs differently from the specification, on purpose.** The specified signing
  procedure leaks through timing. By default this library uses a leak-free variant. Its
  signatures are ordinary QR-UOV signatures and verify with any QR-UOV verifier, but they are
  not byte-identical to the official test vectors. `-DNC_QRUOV_SPEC_COMPAT=ON` gives the
  exact, leaky behaviour. Details: `src/qruov/README.md`.
- **wGCM is provisional.** NIST has not published a complete definition. Where the pre-draft
  leaves choices open, the library offers three profiles taken from the public comments
  (`WGHASH`, `DGGP`, `AVANZI`). Expect the final standard to differ. Details:
  `src/wgcm/README.md`.
- **Accordion follows proposals, not a standard.** NIST's Acc128, Acc256 and BBBAcc are not
  defined yet. HCTR2 and CHCTR2 follow their published specifications; HCTR2 over
  Rijndael-256 is this library's own experiment.
- **Rijndael-256 has no official test vectors yet.**
- **Portable code.** No mandatory CPU extensions, so most of the library is slower than the
  optimised upstream versions. Five exceptions use CPU extensions when the processor has
  them, chosen at run time, with the portable code as the fallback: FAEST, whose upstream code
  has AES-NI and AVX2 code for x86-64 and ARMv8 AES and NEON code for AArch64
  (`-DNC_FAEST_HWACCEL=OFF` builds without it); `nc_aead`, which uses AES-NI with PCLMULQDQ or
  the ARMv8 Cryptography Extensions for AES-GCM and AES key wrap unless built with
  `-DNC_AEAD_HWACCEL=OFF` or run with `NC_CPU_DISABLE=aes`; `nc_mlkem` (and with it the
  hybrids, HPKE and `nc_keys`), which runs mlkem-native's x86_64 AVX2 or AArch64 Neon
  assembly unless built with `-DNC_MLKEM_NATIVE=OFF` or run with `NC_CPU_DISABLE=avx2,asimd`;
  ML-DSA, which runs mldsa-native's x86-64 AVX2 (with POPCNT) or AArch64 Neon assembly
  unless built with `-DNC_MLDSA_NATIVE=OFF` or run with `NC_CPU_DISABLE=avx2` / `asimd`; and
  `nc_hash`, whose SHA-224 / SHA-256 compression uses SHA-NI or the ARMv8 SHA-256
  instructions (the SHA2 sets of SLH-DSA call the same compression) unless built with
  `-DNC_HASH_HWACCEL=OFF` or run with
  `NC_CPU_DISABLE=sha_ni,sha2` (see
  [CPU features](#cpu-features); the variable switches FAEST's accelerated code off as well).
  The assembly of ML-KEM and ML-DSA is the only assembly in the library; upstream proves it in
  HOL Light, and the tests check that the built routines are the proved bytes
  (`src/mlkem/README.md`, `src/mldsa/README.md`). Their timing evidence here is from x86-64
  only. On the development machine the ARM backends were tested only under emulation or not
  at all; on real ARM hardware their tests ran only on GitHub's arm64 runners, see
  `LIMITATIONS.md`.
- **Why hardware AES is on by default.** The rule of the library (`docs/CONVENTIONS.md`) is
  that an accelerated path may be on by default only if it is selected by run-time CPU
  detection with a portable constant-time fallback, gives bit-identical output, is itself
  constant time (no secret-dependent branches or table lookups), and is covered by the same
  known-answer tests and by constant-time targets of its own. The hardware backend of
  `nc_aead` is built that way: the same vectors run on both backends, and the Valgrind
  targets `aead_aes_gcm_hw` and `aead_aes_kw_hw` run the hardware code (0 reports, measured
  on x86-64 only). Every other optional accelerated path stays off by default.
- **The portable code assumes a constant-time multiplier.** GHASH, Poly1305, X25519 and ECDH
  multiply secret values with the processor's multiply instruction. That is constant-time on
  current x86-64 and ARMv8-A processors, but not on some small or old cores. For GHASH there
  is `-DNC_AEAD_GHASH_BITWISE=ON`; for the others the library has no workaround.
- **Only timing was examined.** Power and electromagnetic side channels, and fault attacks,
  are out of scope. The timing checks are evidence, not a formal proof.
- **If the system random generator fails,** every scheme returns an error from key
  generation, signing or encapsulation. No function terminates the process.
- **SQIsign verification is stricter than the reference code.** It rejects field elements
  that are not in canonical form. A few bits of a valid SQIsign signature can still be
  changed without making it invalid; this follows from the specification, which does not
  claim strong unforgeability.

**Everything that is not verified, not covered or not fixable is listed in one place:
[`LIMITATIONS.md`](LIMITATIONS.md).** It also records which test runs the current state
passed. The timing measurements themselves are in
[`docs/CT_EVIDENCE.md`](docs/CT_EVIDENCE.md).

## Python and Rust ports

All 17 schemes, LMS / HSS verification and the eight libraries added around them are also available in Python and
Rust, with every parameter set and function of the C library. Both reproduce the same test
vectors as the C code, bit for bit. The Python native backend binds all 811 functions of the
C headers (807 generated from the scheme headers, the four of `nc_common.h` by hand).

| Port | Where | Notes |
|---|---|---|
| **Python** | [`src_python/`](src_python/README.md) | Package `newciphers`, Python 3.11+, no third-party packages. Two backends behind one API: `native` (the C library, the default) and `pure`. |
| **Rust** | [`src_rust/`](src_rust/README.md) | One crate per scheme, no `unsafe`, one external dependency (`getrandom`), Rust 1.83 or newer. Run `cargo test --release` in `src_rust`. |

How to get, use and test each port, the Python backends and the security statement of each
language are in [Using the library](#using-the-library), in the same order as for C.

Both ports read their test vectors from `tests/kat/` and some reference values from the C test
sources, so their tests need the whole repository.

## Repository layout

```
include/            public headers, one per scheme: nc_<scheme>.h
src/<scheme>/       sources, CMake file, README and upstream licence of each scheme
src/common/         random numbers, secure wipe, audit recorder
tests/              one test program per scheme, plus test_all.c and test_common.c
tests/kat/          known-answer test vectors
tests/ct/           timing-check programs: ct_check, ct_audit, dudect
tools/ct/           scripts that build and run the Valgrind check
tools/keys/         nc_keytool.py: inspect, wrap, unwrap, re-wrap and derive keys
tools/tpm-seal/     optional tool, a project of its own: seal the KEK of nc_keys in a TPM 2.0
                    (tpm2-tss; not built by default, the library does not link it)
tools/release/      scripts that build, test, package and check the release binaries
tools/wycheproof/   scripts that fetch the pinned Project Wycheproof files for ML-KEM, ML-DSA,
                    HPKE and Ascon and convert them to the record files in tests/kat/
tools/acvp/         script that fetches the pinned NIST ACVP files for X-Wing keyGen and
                    Ascon and converts them to the record files in tests/kat/
src_python/         Python package newciphers: native backend, pure port, tests, porting rules
src_rust/           Rust port: Cargo workspace with one crate per scheme
integrations/       TLS integrations, projects of their own: openssl-provider/ (OpenSSL 3
                    provider ncprovider) and rustls/ (rustls CryptoProvider nc_rustls)
docs/               timing evidence, list of markings, reviewer reports, conventions,
                    release procedure and release notes template
.github/workflows/  the release workflow
LIMITATIONS.md      verification status and every known limitation
LICENSE             MIT licence of the code written for this library
```

## Licences

Every scheme keeps the licence of the code it is based on. The licence and notice files are
next to the sources, in `src/<scheme>/`, and the table under
[What is inside](#what-is-inside) gives an overview.

The code written for this library is under the **MIT licence**, see [`LICENSE`](LICENSE):
Rijndael-256, wGCM, Accordion, `nc_lms`, `nc_hash`, `nc_kdf`, `nc_aead`, `nc_hybrid`, `nc_hpke`,
`nc_keys`, the parts of `nc_x25519` and `nc_ecdh` outside their `fiat/` directories, the
common code, the wrappers and headers, the tests, the tools, the integrations, the
documentation, and the Python and Rust ports. The ports of third-party schemes are
translations of that code, so the upstream licence terms apply to them as well.

Third-party code in the eight new libraries:

| Where | Code | Version | Licence |
|---|---|---|---|
| `src/x25519/fiat/` | fiat-crypto, field arithmetic for Curve25519 (`curve25519_64.c`, `curve25519_32.c`), unchanged | commit `88d4884b1206953d47654a6d91b0fab7849a4866` | "MIT OR Apache-2.0 OR BSD-1-Clause", at the user's option; libnewciphers uses it under the MIT licence. `LICENSE-MIT`, `LICENSE-APACHE`, `LICENSE-BSD-1`, `COPYRIGHT` and `AUTHORS` are next to the files |
| `src/ecdh/fiat/` | fiat-crypto, field arithmetic for P-256 and P-384 (`p256_64.c`, `p256_32.c`, `p384_64.c`, `p384_32.c`), unchanged | the same commit | the same; the licence files are in `src/ecdh/` and `src/ecdh/fiat/` |

An installation carries all of this: the install rules copy every licence, notice, copyright
and authors file of each scheme that was built to `share/licenses/newciphers/third_party/`,
write the index `THIRD_PARTY_LICENSES.txt`, and refuse to be generated if a scheme with
third-party code has no licence file. The rustls integration has dependencies of its own;
their versions and licences are listed in `integrations/rustls/README.md`.

Third-party test data. The files under `tests/kat/` come from the sources named in the
`README.md` of each directory (or in the file headers) and are used by the test programs
only: they are not compiled into any library and are not part of an installation, so
`THIRD_PARTY_LICENSES.txt` does not list them. The test vectors of Project Wycheproof
(<https://github.com/C2SP/wycheproof>, commit `cb2308fa39a7451e03405ef4796d62dc9924d82d`) are
under the Apache License 2.0:

| Where | Data | Licence text |
|---|---|---|
| `tests/kat/mlkem/wycheproof_*.txt` (12 files), `tests/kat/mldsa/wycheproof_*.txt` (9 files) | ML-KEM and ML-DSA vectors, converted to a line format by `tools/wycheproof/convert_mlkem_mldsa.py` (a changed form of the originals: every test and every value kept; source files and SHA-256 in the two `README.md`) | `tests/kat/mlkem/LICENSE.wycheproof`, `tests/kat/mldsa/LICENSE.wycheproof` (the upstream `LICENSE`, unchanged; upstream has no `NOTICE` file) |
| `tests/kat/hpke/wycheproof_*.txt` (12 files), `tests/kat/ascon/wycheproof_ascon_sp800_232_aead128_test.txt` | HPKE and Ascon-AEAD128 vectors, converted by `tools/wycheproof/convert_hpke_ascon.py` (every test and every value kept; source files and SHA-256 in the two `README.md`) | `tests/kat/hpke/LICENSE.wycheproof`, `tests/kat/ascon/LICENSE.wycheproof` (the upstream `LICENSE`, unchanged) |
| `tests/kat/aead/wycheproof_*`, `tests/kat/kdf/hkdf_*_test.json` and `hmac_*_test.json`, `tests/kat/x25519/wycheproof_x25519_test.json`, `tests/kat/ecdh/wycheproof_ecdh_ecpoint.txt` | AEAD, key wrap, HKDF, HMAC, X25519 and ECDH vectors | the same licence; source and commit are in the `README.md` of each directory |

The NIST ACVP vectors (<https://github.com/usnistgov/ACVP-Server>, commit
`c719d09ba78c58c8a2083f0967c23fafb2e088bc`) in `tests/kat/hybrid/acvp_xwing_keygen.txt` and
`tests/kat/ascon/acvp_ascon_*.txt` are under the NIST software notice, copied next to them as
`LICENSE.acvp`; they were converted by `tools/acvp/convert_xwing_ascon.py` (source files and
SHA-256 in the two `README.md`). The other ACVP files under `tests/kat/` name their source in
the `README.md` of their directory.

## Acknowledgements

This library builds on the work of the ML-KEM, ML-DSA and SLH-DSA teams of the
pq-code-package project, and of the Ascon, HQC, FAEST, MAYO, UOV, QR-UOV, SNOVA, MQOM, SDitH
and SQIsign teams, and on Google's HCTR2 reference vectors. The field arithmetic of X25519
and of the NIST curves is the work of the fiat-crypto project; the AES and GHASH code of
`nc_aead` follows designs published with BearSSL (Thomas Pornin) and the S-box circuit of
Boyar and Peralta.
