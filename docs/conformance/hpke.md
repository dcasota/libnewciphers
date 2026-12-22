# RFC 9180 conformance matrix of nc_hpke

<!-- conformance-matrix v1 module=hpke spec=RFC9180 sha256=f45a8b7c30231b26d668b1e8168074e5ab514b174d656b67e859895117f1f8f6 sections=4,5,6,7,8,9,10 -->

Every normative statement of RFC 9180 that a conformance audit has to account for, mapped to the
code and the tests of the C library (`include/nc_hpke.h`, `src/hpke/nc_hpke.c`), the Rust port
(`src_rust/nc_hpke`) and the pure-Python port (`src_python/newciphers/hpke`). Built and checked
with the project skill `spec-conformance-audit` (`.claude/skills/spec-conformance-audit/SKILL.md`);
the format is `.claude/skills/spec-conformance-audit/reference/matrix-template.md`.

- **Specification text:** `https://www.rfc-editor.org/rfc/rfc9180.txt`, fetched 2026-12-22,
  4,810 lines, SHA-256 `f45a8b7c30231b26d668b1e8168074e5ab514b174d656b67e859895117f1f8f6`.
  Sections in scope: 4 to 10 (1 to 3 are introduction and notation, 11 IANA, 12 references,
  Appendix A the test vectors that the tests read). Section 6 has no candidate.
- **Candidates:** `extract_requirements.py` pre-selects 105 statements of sections 4 to 10
  (BCP 14 keywords, length and range rules, lower-case "must" and "should", pseudocode that
  raises, the limits table). Each one is either a row of the requirements table (45) or a row of
  the table of candidates that are not requirements on the library (60), with the reason.
- **Code:** `92137a1` (2026-12-22) with the HPKE conformance fixes (pull request
  `hpke-conformance-fixes`). Every `path:line` below has a fingerprint in
  the comment at the end of this file; `check_matrix.py` fails when a cited line changes.
- **Not implemented:** DHKEM(P-521) and DHKEM(X448) (`include/nc_hpke.h:9-11`). Rows about them
  are limited to the three DHKEMs the library has.
- **Python column:** the pure port (`NEWCIPHERS_BACKEND=pure`). With the default native backend
  every call goes to the C library (`src_python/newciphers/hpke/README.md:59-61`), so the C
  column is the verdict of the native backend.
- **Post-quantum part:** the ML-KEM and hybrid KEMs and the one-stage KDFs follow
  draft-ietf-hpke-pq-05 and draft-ietf-hpke-hpke-05, which are not audited here. Where an RFC
  9180 rule applies to every KEM (ikm length), the rows say what the library does for them.

**Stable columns.** The requirements table has the columns `ID | Section | Level | Party |
Requirement | Limit | C | Rust | Python | Verdict` in this order, and `check_matrix.py` refuses
any other layout. Other tools may parse it:

- `ID` is `RFC9180-<section>-<letter>`, the candidate number of `extract_requirements.py` for the
  text with the SHA-256 above; `Requirement` is the exact candidate text in quotes.
- `Limit` states the bound in the library's terms (`len(ikm) >= Nsk`, `L <= 255 * Nh`), or `-`.
- A language cell is `<status>; code <refs>; test <refs>; doc <refs>; note <text>` (the parts
  after the status are optional and in this order); status is one of `enforced`, `holds` (true
  by construction, shown by vectors), `not enforced`, `deviates`, `caller` (a duty of the
  application), `n/a`; refs are `` `path:line` `` or `` `path:first-last` ``.
- `Verdict` is `conformant`, `deviation recorded`, `caller documented`, `n/a` or
  `finding: <classes> (F<n>)`.

**Summary.** 45 requirement rows: 30 conformant, 5 deviation recorded (X25519 private keys are
stored unclamped; the PSK minimum is 32 bytes, not Nh; the RECOMMENDED 64-byte input limit is
not imposed), 10 caller documented, no open findings. No MUST of RFC 9180 is violated. The five
findings of the first version are listed with their resolution at the end.

## Requirements

| ID | Section | Level | Party | Requirement | Limit | C | Rust | Python | Verdict |
|---|---|---|---|---|---|---|---|---|---|
| RFC9180-4-a | 4 | SHOULD | caller, implementation | "- DeriveKeyPair(ikm): Deterministic algorithm to derive a key pair (skX, pkX) from the byte string ikm, where ikm SHOULD have at least Nsk bytes of entropy (see Section 7.1.3 for discussion)." | len(ikm) >= Nsk: 32 (P-256, X25519), 48 (P-384); the library also 64 (ML-KEM) and 32 (hybrid KEMs) | enforced; code `src/hpke/nc_hpke.c:532`, `src/hpke/nc_hpke.c:650`; test `tests/test_hpke.c:1006`, `tests/test_hpke.c:1020`, `tests/test_hpke.c:1044`; note entropy cannot be checked; the caller rule is at `src/hpke/README.md:209-210` | enforced; code `src_rust/nc_hpke/src/lib.rs:952`, `src_rust/nc_hpke/src/lib.rs:1083`; test `src_rust/nc_hpke/tests/kat.rs:1030`; note entropy cannot be checked; `src_rust/nc_hpke/README.md:44` | enforced; code `src_python/newciphers/hpke/core.py:417`, `src_python/newciphers/hpke/core.py:490`; test `src_python/tests/test_hpke.py:347`; note entropy cannot be checked; `src_python/newciphers/hpke/README.md:33` | conformant |
| RFC9180-4-d | 4 | MUST | implementation | "If used inside a KEM algorithm, suite_id MUST start with "KEM" and identify this KEM algorithm; if used in the remainder of HPKE, it MUST start with "HPKE" and identify the entire ciphersuite in use." | suite_id = "KEM" \|\| I2OSP(kem_id, 2) inside the KEM, "HPKE" \|\| kem_id \|\| kdf_id \|\| aead_id elsewhere | holds; code `src/hpke/nc_hpke.c:146-160`; test `tests/test_hpke.c:1617` | holds; code `src_rust/nc_hpke/src/lib.rs:516-525`; test `src_rust/nc_hpke/tests/kat.rs:236` | holds; code `src_python/newciphers/hpke/core.py:99`, `src_python/newciphers/hpke/core.py:786-787`; test `src_python/tests/test_hpke.py:199` | conformant |
| RFC9180-4.1-a | 4.1 | MUST | implementation | "Implementations MUST make sure to use the constants (Nh) and function calls (LabeledExtract and LabeledExpand) of the appropriate KDF when implementing DHKEM." | the DHKEM uses the hash of its own KDF (P-256, X25519: SHA-256; P-384: SHA-384) | holds; code `src/hpke/nc_hpke.c:37-39`, `src/hpke/nc_hpke.c:528`; test `tests/test_hpke.c:1617`; note the RFC vectors combine every DHKEM with all three KDFs | holds; code `src_rust/nc_hpke/src/lib.rs:960`; test `src_rust/nc_hpke/tests/kat.rs:236` | holds; code `src_python/newciphers/hpke/core.py:421`; test `src_python/tests/test_hpke.py:199` | conformant |
| RFC9180-4.1-b | 4.1 | MUST | sender, recipient | "Senders and recipients MUST validate KEM inputs and outputs as described in Section 7.1." | see RFC9180-7.1.4-a to -e | enforced; code `src/hpke/nc_hpke.c:1094`, `src/hpke/nc_hpke.c:599`, `src/hpke/nc_hpke.c:618`, `src/hpke/nc_hpke.c:621`; test `tests/test_hpke.c:904-906`, `tests/test_hpke.c:887-893` | enforced; code `src_rust/nc_hpke/src/lib.rs:1732`, `src_rust/nc_hpke/src/lib.rs:1038`, `src_rust/nc_hpke/src/lib.rs:1058`, `src_rust/nc_hpke/src/lib.rs:1063`; test `src_rust/nc_hpke/tests/kat.rs:877-882`, `src_rust/nc_hpke/tests/kat.rs:859-869` | enforced; code `src_python/newciphers/hpke/core.py:846`, `src_python/newciphers/hpke/core.py:442`, `src_python/newciphers/hpke/core.py:451`, `src_python/newciphers/hpke/core.py:454`; test `src_python/tests/test_hpke.py:595-597`, `src_python/tests/test_hpke.py:587-591` | conformant |
| RFC9180-5.1-a | 5.1 | MUST | sender, recipient | "Senders and recipients MUST validate KEM inputs and outputs as described in Section 7.1." | see RFC9180-7.1.4-a to -e | enforced; code `src/hpke/nc_hpke.c:1094`, `src/hpke/nc_hpke.c:599`, `src/hpke/nc_hpke.c:618`, `src/hpke/nc_hpke.c:621`; test `tests/test_hpke.c:904-906`, `tests/test_hpke.c:887-893` | enforced; code `src_rust/nc_hpke/src/lib.rs:1732`, `src_rust/nc_hpke/src/lib.rs:1038`, `src_rust/nc_hpke/src/lib.rs:1058`, `src_rust/nc_hpke/src/lib.rs:1063`; test `src_rust/nc_hpke/tests/kat.rs:877-882`, `src_rust/nc_hpke/tests/kat.rs:859-869` | enforced; code `src_python/newciphers/hpke/core.py:846`, `src_python/newciphers/hpke/core.py:442`, `src_python/newciphers/hpke/core.py:451`, `src_python/newciphers/hpke/core.py:454`; test `src_python/tests/test_hpke.py:595-597`, `src_python/tests/test_hpke.py:587-591` | conformant |
| RFC9180-5.1-b | 5.1 | MUST | implementation | "The psk and psk_id fields MUST appear together or not at all." | psklen = 0 if and only if psk_idlen = 0 | enforced; code `src/hpke/nc_hpke.c:952`; test `tests/test_hpke.c:764`, `tests/test_hpke.c:766`, `tests/test_hpke.c:769` | enforced; code `src_rust/nc_hpke/src/lib.rs:1356`; test `src_rust/nc_hpke/tests/kat.rs:703-714` | enforced; code `src_python/newciphers/hpke/core.py:664-665`; test `src_python/tests/test_hpke.py:516-518` | conformant |
| RFC9180-5.1-c | 5.1 | MUST | implementation | "That is, if a non-default value is provided for one of them, then the other MUST be set to a non-default value." | psklen = 0 if and only if psk_idlen = 0 | enforced; code `src/hpke/nc_hpke.c:952`; test `tests/test_hpke.c:764`, `tests/test_hpke.c:766`, `tests/test_hpke.c:769` | enforced; code `src_rust/nc_hpke/src/lib.rs:1356`; test `src_rust/nc_hpke/tests/kat.rs:703-714` | enforced; code `src_python/newciphers/hpke/core.py:664-665`; test `src_python/tests/test_hpke.py:516-518` | conformant |
| RFC9180-5.1-i | 5.1 | - | implementation | "VerifyPSKInputs: if got_psk != got_psk_id: raise Exception("Inconsistent PSK inputs")" | psklen = 0 if and only if psk_idlen = 0 | enforced; code `src/hpke/nc_hpke.c:952`; test `tests/test_hpke.c:764`, `tests/test_hpke.c:766`, `tests/test_hpke.c:769` | enforced; code `src_rust/nc_hpke/src/lib.rs:1356`; test `src_rust/nc_hpke/tests/kat.rs:703-714` | enforced; code `src_python/newciphers/hpke/core.py:664-665`; test `src_python/tests/test_hpke.py:516-518` | conformant |
| RFC9180-5.1-j | 5.1 | - | implementation | "VerifyPSKInputs: if got_psk and (mode in [mode_base, mode_auth]): raise Exception("PSK input provided when not needed")" | Base and Auth mode: psklen = psk_idlen = 0 | enforced; code `src/hpke/nc_hpke.c:953`; test `tests/test_hpke.c:760` | enforced; code `src_rust/nc_hpke/src/lib.rs:1356`; test `src_rust/nc_hpke/tests/kat.rs:693-697` | enforced; code `src_python/newciphers/hpke/core.py:666-667`; test `src_python/tests/test_hpke.py:514` | conformant |
| RFC9180-5.1-k | 5.1 | - | implementation | "VerifyPSKInputs: if (not got_psk) and (mode in [mode_psk, mode_auth_psk]): raise Exception("Missing required PSK input")" | PSK and AuthPSK mode: psklen > 0 | enforced; code `src/hpke/nc_hpke.c:954`; test `tests/test_hpke.c:762` | enforced; code `src_rust/nc_hpke/src/lib.rs:1356`; test `src_rust/nc_hpke/tests/kat.rs:698-702` | enforced; code `src_python/newciphers/hpke/core.py:666-667`; test `src_python/tests/test_hpke.py:515` | conformant |
| RFC9180-5.1.2-b | 5.1.2 | MUST | caller, implementation | "The PSK MUST have at least 32 bytes of entropy and SHOULD be of length Nh bytes or longer." | psklen >= 32 (MUST, entropy); psklen >= Nh (SHOULD) | deviates; code `src/hpke/nc_hpke.c:955`; test `tests/test_hpke.c:771`; doc `include/nc_hpke.h:122-129`, `src/hpke/README.md:186-194`; note the MUST (32 bytes of entropy) is enforced as psklen >= 32; the SHOULD (Nh bytes: 48 for HKDF-SHA384, 64 for HKDF-SHA512 and SHAKE256, TurboSHAKE256) is not, by decision: 32 bytes meet the security level of every suite, and the RFC's own vectors use 32-byte PSKs with HKDF-SHA512 | deviates; code `src_rust/nc_hpke/src/lib.rs:1359`; test `src_rust/nc_hpke/tests/kat.rs:716-720`; doc `src_rust/nc_hpke/src/lib.rs:152-158`, `src/hpke/README.md:186-194`; note as in C: 32 bytes enforced, Nh not, by the same decision | deviates; code `src_python/newciphers/hpke/core.py:668-669`; test `src_python/tests/test_hpke.py:519`; doc `src_python/newciphers/hpke/core.py:71-77`, `src/hpke/README.md:186-194`; note as in C: 32 bytes enforced, Nh not, by the same decision | deviation recorded |
| RFC9180-5.1.4-a | 5.1.4 | MUST | caller, implementation | "The PSK MUST have at least 32 bytes of entropy and SHOULD be of length Nh bytes or longer." | psklen >= 32 (MUST, entropy); psklen >= Nh (SHOULD) | deviates; code `src/hpke/nc_hpke.c:955`; test `tests/test_hpke.c:771`; doc `include/nc_hpke.h:122-129`, `src/hpke/README.md:186-194`; note the MUST (32 bytes of entropy) is enforced as psklen >= 32; the SHOULD (Nh bytes: 48 for HKDF-SHA384, 64 for HKDF-SHA512 and SHAKE256, TurboSHAKE256) is not, by decision: 32 bytes meet the security level of every suite, and the RFC's own vectors use 32-byte PSKs with HKDF-SHA512 | deviates; code `src_rust/nc_hpke/src/lib.rs:1359`; test `src_rust/nc_hpke/tests/kat.rs:716-720`; doc `src_rust/nc_hpke/src/lib.rs:152-158`, `src/hpke/README.md:186-194`; note as in C: 32 bytes enforced, Nh not, by the same decision | deviates; code `src_python/newciphers/hpke/core.py:668-669`; test `src_python/tests/test_hpke.py:519`; doc `src_python/newciphers/hpke/core.py:71-77`, `src/hpke/README.md:186-194`; note as in C: 32 bytes enforced, Nh not, by the same decision | deviation recorded |
| RFC9180-5.2-b | 5.2 | MUST | implementation | "Implementations MAY use a sequence number that is shorter than the nonce length (padding on the left with zero), but MUST raise an error if the sequence number overflows." | seq <= 2^64 - 2 before a Seal or Open (the library keeps seq in 64 bits, as the MAY allows) | enforced; code `src/hpke/nc_hpke.c:1196`, `src/hpke/nc_hpke.c:1226`; test `tests/test_hpke.c:828-834`; note 64-bit sequence number, refused at 2^64 - 1 (`include/nc_hpke.h:264-265`) | enforced; code `src_rust/nc_hpke/src/lib.rs:1594`, `src_rust/nc_hpke/src/lib.rs:1620`; test `src_rust/nc_hpke/src/lib.rs:2039`, `src_rust/nc_hpke/src/lib.rs:2041` | enforced; code `src_python/newciphers/hpke/core.py:727-728`; test `src_python/tests/test_hpke.py:560-562` | conformant |
| RFC9180-5.2-c | 5.2 | - | recipient | "ContextR.Open: if pt == OpenError: raise OpenError" | a failed Open raises OpenError and does not advance seq; ctlen < Nt is a failed Open | enforced; code `src/hpke/nc_hpke.c:1227`, `src/hpke/nc_hpke.c:1241`; test `tests/test_hpke.c:813-815`, `tests/test_hpke.c:576-577` | enforced; code `src_rust/nc_hpke/src/lib.rs:1623`, `src_rust/nc_hpke/src/lib.rs:1634-1635`; test `src_rust/nc_hpke/tests/kat.rs:778-781` | enforced; code `src_python/newciphers/hpke/core.py:760-761`; test `src_python/tests/test_hpke.py:548-550` | conformant |
| RFC9180-5.2-d | 5.2 | - | implementation | "Context<ROLE>.IncrementSeq: if self.seq >= (1 << (8*Nn)) - 1: raise MessageLimitReachedError" | seq <= 2^64 - 2 before a Seal or Open (the library keeps seq in 64 bits, as the MAY allows) | enforced; code `src/hpke/nc_hpke.c:1196`, `src/hpke/nc_hpke.c:1226`; test `tests/test_hpke.c:828-834`; note 64-bit sequence number, refused at 2^64 - 1 (`include/nc_hpke.h:264-265`) | enforced; code `src_rust/nc_hpke/src/lib.rs:1594`, `src_rust/nc_hpke/src/lib.rs:1620`; test `src_rust/nc_hpke/src/lib.rs:2039`, `src_rust/nc_hpke/src/lib.rs:2041` | enforced; code `src_python/newciphers/hpke/core.py:727-728`; test `src_python/tests/test_hpke.py:560-562` | conformant |
| RFC9180-5.2-e | 5.2 | MUST NOT | implementation | "The sender's context MUST NOT be used for decryption." | Open on a sender context is refused | enforced; code `src/hpke/nc_hpke.c:1224`; test `tests/test_hpke.c:807` | enforced; code `src_rust/nc_hpke/src/lib.rs:1614`; test `src_rust/nc_hpke/tests/kat.rs:774` | enforced; code `src_python/newciphers/hpke/core.py:723-724`; test `src_python/tests/test_hpke.py:544` | conformant |
| RFC9180-5.2-f | 5.2 | MUST NOT | implementation | "Similarly, the recipient's context MUST NOT be used for encryption." | Seal on a receiver context is refused | enforced; code `src/hpke/nc_hpke.c:1194`; test `tests/test_hpke.c:805` | enforced; code `src_rust/nc_hpke/src/lib.rs:1588`; test `src_rust/nc_hpke/tests/kat.rs:772` | enforced; code `src_python/newciphers/hpke/core.py:723-724`; test `src_python/tests/test_hpke.py:542` | conformant |
| RFC9180-5.2-h | 5.2 | MUST | implementation | "If ContextS.Seal() or ContextR.Open() would cause the seq field to overflow, then the implementation MUST fail with an error." | seq <= 2^64 - 2 before a Seal or Open (the library keeps seq in 64 bits, as the MAY allows) | enforced; code `src/hpke/nc_hpke.c:1196`, `src/hpke/nc_hpke.c:1226`; test `tests/test_hpke.c:828-834`; note 64-bit sequence number, refused at 2^64 - 1 (`include/nc_hpke.h:264-265`) | enforced; code `src_rust/nc_hpke/src/lib.rs:1594`, `src_rust/nc_hpke/src/lib.rs:1620`; test `src_rust/nc_hpke/src/lib.rs:2039`, `src_rust/nc_hpke/src/lib.rs:2041` | enforced; code `src_python/newciphers/hpke/core.py:727-728`; test `src_python/tests/test_hpke.py:560-562` | conformant |
| RFC9180-5.3-a | 5.3 | - | implementation | "For the KDFs defined in this specification, L has a maximum value of 255*Nh." | Export: L <= 255 * Nh (HKDF); the one-stage KDFs of the drafts: L <= 65535 | enforced; code `src/hpke/nc_hpke.c:1265`, `src/hpke/nc_hpke.c:197`; test `tests/test_hpke.c:796`, `tests/test_hpke.c:799` | enforced; code `src_rust/nc_hpke/src/lib.rs:1648`, `src_rust/nc_hpke/src/lib.rs:585`; test `src_rust/nc_hpke/tests/kat.rs:764-768` | enforced; code `src_python/newciphers/hpke/core.py:774`, `src_python/newciphers/hpke/core.py:295`; test `src_python/tests/test_hpke.py:538-539` | conformant |
| RFC9180-7.1.1-a | 7.1.1 | MUST | implementation | "Some deserialized public keys MUST be validated before they can be used." | DeserializePublicKey validates (see RFC9180-7.1.4-b, -d) | enforced; code `src/hpke/nc_hpke.c:815-816`; test `tests/test_hpke.c:904` | enforced; code `src_rust/nc_hpke/src/lib.rs:1240`; test `src_rust/nc_hpke/tests/kat.rs:877` | enforced; code `src_python/newciphers/hpke/core.py:573`; test `src_python/tests/test_hpke.py:595` | conformant |
| RFC9180-7.1.2-b | 7.1.2 | MUST | implementation | "If the private key is an integer outside the range [0, order-1], where order is the order of the curve being used, the private key MUST be reduced to its representative in [0, order-1] before being serialized." | P-256, P-384: private key in [1, n-1] | holds; code `src/hpke/nc_hpke.c:831-832`, `src/hpke/nc_hpke.c:554`; test `tests/test_hpke.c:916`, `tests/test_hpke.c:919`; note every private key the library makes or accepts is in [1, n-1]; SerializePrivateKey is the identity | holds; code `src_rust/nc_hpke/src/lib.rs:1247-1249`, `src_rust/nc_hpke/src/lib.rs:976`; test `src_rust/nc_hpke/tests/kat.rs:893-901` | holds; code `src_python/newciphers/hpke/core.py:578-581`, `src_python/newciphers/hpke/core.py:429`; test `src_python/tests/test_hpke.py:602-604` | conformant |
| RFC9180-7.1.2-d | 7.1.2 | MUST | implementation | "The SerializePrivateKey() function MUST clamp its output and the DeserializePrivateKey() function MUST clamp its input, where _clamping_ refers to the bitwise operations performed on k in the decodeScalar25519() and decodeScalar448() functions defined in Section 5 of [RFC7748]." | X25519: serialised private key clamped | deviates; code `src/hpke/nc_hpke.c:540`; test `tests/test_hpke.c:1617`; doc `include/nc_hpke.h:34-37`, `src/hpke/README.md:35-38`; note the 32 bytes are kept as derived and clamped inside every scalar multiplication; the RFC vectors print unclamped skRm, skEm | deviates; code `src_rust/nc_hpke/src/lib.rs:962`; test `src_rust/nc_hpke/tests/kat.rs:236`; doc `src_rust/nc_hpke/README.md:19`, `src/hpke/README.md:35-38` | deviates; code `src_python/newciphers/hpke/core.py:423`; test `src_python/tests/test_hpke.py:199`; doc `src_python/newciphers/hpke/README.md:19`, `src/hpke/README.md:35-38` | deviation recorded |
| RFC9180-7.1.2-e | 7.1.2 | SHOULD | implementation | "To catch invalid keys early on, implementors of DHKEMs SHOULD check that deserialized private keys are not equivalent to 0 (mod order), where order is the order of the DH group." | P-256, P-384: deserialized private key != 0 mod n (the library: in [1, n-1]) | enforced; code `src/hpke/nc_hpke.c:831-832`, `src/ecdh/ecdh_curve.inc:340`; test `tests/test_hpke.c:916`, `tests/test_hpke.c:919` | enforced; code `src_rust/nc_hpke/src/lib.rs:1247-1249`; test `src_rust/nc_hpke/tests/kat.rs:893-901` | enforced; code `src_python/newciphers/hpke/core.py:578-581`; test `src_python/tests/test_hpke.py:602-604` | conformant |
| RFC9180-7.1.3-a | 7.1.3 | SHOULD | caller, implementation | "For a given KEM, the ikm parameter given to DeriveKeyPair() SHOULD have length at least Nsk, and SHOULD have at least Nsk bytes of entropy." | len(ikm) >= Nsk: 32 (P-256, X25519), 48 (P-384); the library also 64 (ML-KEM) and 32 (hybrid KEMs) | enforced; code `src/hpke/nc_hpke.c:532`, `src/hpke/nc_hpke.c:650`; test `tests/test_hpke.c:1006`, `tests/test_hpke.c:1020`, `tests/test_hpke.c:1044`; note entropy cannot be checked; the caller rule is at `src/hpke/README.md:209-210` | enforced; code `src_rust/nc_hpke/src/lib.rs:952`, `src_rust/nc_hpke/src/lib.rs:1083`; test `src_rust/nc_hpke/tests/kat.rs:1030`; note entropy cannot be checked; `src_rust/nc_hpke/README.md:44` | enforced; code `src_python/newciphers/hpke/core.py:417`, `src_python/newciphers/hpke/core.py:490`; test `src_python/tests/test_hpke.py:347`; note entropy cannot be checked; `src_python/newciphers/hpke/README.md:33` | conformant |
| RFC9180-7.1.3-b | 7.1.3 | - | implementation | "For P-256, P-384, and P-521, the DeriveKeyPair() function of the KEM performs rejection sampling over field elements:" | P-256, P-384: candidates LabeledExpand(dkp_prk, "candidate", I2OSP(counter, 1), Nsk), bitmask 0xFF | holds; code `src/hpke/nc_hpke.c:544-558`; test `tests/test_hpke.c:1617` | holds; code `src_rust/nc_hpke/src/lib.rs:966-980`; test `src_rust/nc_hpke/tests/kat.rs:236` | holds; code `src_python/newciphers/hpke/core.py:425-432`; test `src_python/tests/test_hpke.py:199` | conformant |
| RFC9180-7.1.3-c | 7.1.3 | - | implementation | "DeriveKeyPair: if counter > 255: raise DeriveKeyPairError" | at most 256 candidates (counter 0 to 255), then DeriveKeyPairError | enforced; code `src/hpke/nc_hpke.c:544-545`; note no test: no ikm is known whose 256 candidates are all >= n (probability below 2^-8000) | enforced; code `src_rust/nc_hpke/src/lib.rs:966`, `src_rust/nc_hpke/src/lib.rs:980`; note no test: as in C | enforced; code `src_python/newciphers/hpke/core.py:425`, `src_python/newciphers/hpke/core.py:432`; note no test: as in C | conformant |
| RFC9180-7.1.4-a | 7.1.4 | MUST | sender, recipient | "The following public keys are subject to validation if the group requires public key validation: the sender MUST validate the recipient's public key pkR; the recipient MUST validate the ephemeral public key pkE; in authenticated modes, the recipient MUST validate the sender's static public key pkS." | pkR validated by the sender, pkE (enc) and pkS by the recipient | enforced; code `src/hpke/nc_hpke.c:1094`, `src/hpke/nc_hpke.c:599`, `src/hpke/nc_hpke.c:618`, `src/hpke/nc_hpke.c:621`; test `tests/test_hpke.c:904-906`, `tests/test_hpke.c:887-893` | enforced; code `src_rust/nc_hpke/src/lib.rs:1732`, `src_rust/nc_hpke/src/lib.rs:1038`, `src_rust/nc_hpke/src/lib.rs:1058`, `src_rust/nc_hpke/src/lib.rs:1063`; test `src_rust/nc_hpke/tests/kat.rs:877-882`, `src_rust/nc_hpke/tests/kat.rs:859-869` | enforced; code `src_python/newciphers/hpke/core.py:846`, `src_python/newciphers/hpke/core.py:442`, `src_python/newciphers/hpke/core.py:451`, `src_python/newciphers/hpke/core.py:454`; test `src_python/tests/test_hpke.py:595-597`, `src_python/tests/test_hpke.py:587-591` | conformant |
| RFC9180-7.1.4-b | 7.1.4 | MUST | sender, recipient | "For P-256, P-384, and P-521, senders and recipients MUST perform partial public key validation on all public key inputs, as defined in Section 5.6.2.3.4 of [keyagreement]." | P-256, P-384: uncompressed format byte, coordinates < p, point on the curve, not infinity | enforced; code `src/hpke/nc_hpke.c:424-425`, `src/ecdh/ecdh_curve.inc:413`; test `tests/test_hpke.c:904-914` | enforced; code `src_rust/nc_hpke/src/lib.rs:841-842`, `src_rust/nc_ecdh/src/curve.rs:268`; test `src_rust/nc_hpke/tests/kat.rs:877-891` | enforced; code `src_python/newciphers/hpke/core.py:555`, `src_python/newciphers/ecdh/core.py:59`; test `src_python/tests/test_hpke.py:595-600` | conformant |
| RFC9180-7.1.4-c | 7.1.4 | MUST | sender, recipient | "Additionally, senders and recipients MUST ensure the Diffie-Hellman shared secret is not the point at infinity." | P-256, P-384: the shared point is not infinity | enforced; code `src/ecdh/ecdh_curve.inc:437-440`; note no test: unreachable after the validation of RFC9180-7.1.4-b (prime order, 0 < d < n; `src/ecdh/ecdh_curve.inc:430-433`) | enforced; code `src_rust/nc_ecdh/src/curve.rs:394-398`; note no test: as in C | enforced; code `src_python/newciphers/ecdh/core.py:231`; note no test: as in C | conformant |
| RFC9180-7.1.4-d | 7.1.4 | MUST | sender, recipient | "For X25519 and X448, public keys and Diffie-Hellman outputs MUST be validated as described in [RFC7748]." | X25519: all-zero DH output refused (low-order pkR, pkE, pkS) | enforced; code `src/hpke/nc_hpke.c:442`; test `tests/test_hpke.c:887-893`; note every 32-byte public key is accepted, as RFC 7748 specifies; the all-zero result is refused | enforced; code `src_rust/nc_hpke/src/lib.rs:856-857`; test `src_rust/nc_hpke/tests/kat.rs:859-869` | enforced; code `src_python/newciphers/hpke/core.py:117-118`; test `src_python/tests/test_hpke.py:587-591` | conformant |
| RFC9180-7.1.4-e | 7.1.4 | MUST | recipient | "In particular, recipients MUST check whether the Diffie-Hellman shared secret is the all-zero value and abort if so." | X25519: all-zero DH output refused (low-order pkE, pkS) | enforced; code `src/hpke/nc_hpke.c:442`; test `tests/test_hpke.c:887-893`; note every 32-byte public key is accepted, as RFC 7748 specifies; the all-zero result is refused | enforced; code `src_rust/nc_hpke/src/lib.rs:856-857`; test `src_rust/nc_hpke/tests/kat.rs:859-869` | enforced; code `src_python/newciphers/hpke/core.py:117-118`; test `src_python/tests/test_hpke.py:587-591` | conformant |
| RFC9180-7.1.5-a | 7.1.5 | OPTIONAL | implementation | "The AuthEncap() and AuthDecap() functions are OPTIONAL." | Auth and AuthPSK only for KEMs with AuthEncap (the three DHKEMs) | enforced; code `src/hpke/nc_hpke.c:100`, `src/hpke/nc_hpke.c:1084-1085`; test `tests/test_hpke.c:492`, `tests/test_hpke.c:497` | enforced; code `src_rust/nc_hpke/src/lib.rs:481-482`, `src_rust/nc_hpke/src/lib.rs:1702-1704`; test `src_rust/nc_hpke/tests/kat.rs:355`, `src_rust/nc_hpke/tests/kat.rs:361` | enforced; code `src_python/newciphers/hpke/core.py:247-248`, `src_python/newciphers/hpke/core.py:831-833`; test `src_python/tests/test_hpke.py:244-246` | conformant |
| RFC9180-7.2.1-c | 7.2.1 | - | implementation | "Table: Application Input Limits (lines 1129-1142)" | HKDF-SHA256: psk <= 2^61 - 88, psk_id <= 2^61 - 93, info <= 2^61 - 91, exporter_context <= 2^61 - 120, ikm <= 2^61 - 84; SHA-384/512 limits exceed 2^64 | enforced; code `src/hpke/nc_hpke.c:127-131`, `src/hpke/nc_hpke.c:959-961`, `src/hpke/nc_hpke.c:1266`, `src/hpke/nc_hpke.c:532`; test `tests/test_hpke.c:1132-1138`, `tests/test_hpke.c:1141-1151`, `tests/test_hpke.c:1155-1156`; doc `src/hpke/README.md:23`, `src/hpke/README.md:211-215`; note ikm and ikmE are checked in dhkem_derive, the one function every DHKEM derivation goes through (also nc_hpke_kem_encap_derand), before the input is read; the tests pass one byte above each limit with a 64-byte buffer | enforced; code `src_rust/nc_hpke/src/lib.rs:536-540`, `src_rust/nc_hpke/src/lib.rs:546-548`, `src_rust/nc_hpke/src/lib.rs:952`, `src_rust/nc_hpke/src/lib.rs:1369-1373`, `src_rust/nc_hpke/src/lib.rs:1649`; test `src_rust/nc_hpke/src/lib.rs:1994-2015`; doc `src_rust/nc_hpke/README.md:19`; note ikm and ikm_e are checked in dhkem_derive (ikm_too_long), as in C; the test covers the ikm predicate; for psk, psk_id, info and exporter_context a slice of 2^61 bytes cannot be made | enforced; code `src_python/newciphers/hpke/core.py:178-182`, `src_python/newciphers/hpke/core.py:185-189`, `src_python/newciphers/hpke/core.py:419`, `src_python/newciphers/hpke/core.py:674-676`, `src_python/newciphers/hpke/core.py:774`; test `src_python/tests/test_hpke.py:395-409`; doc `src_python/newciphers/hpke/README.md:19`; note ikm and ikmE are checked in _dhkem_derive (_ikm_too_long), as in C; the test covers the ikm predicate of the pure port; a bytes object of 2^61 bytes cannot be made | conformant |
| RFC9180-7.2.1-g | 7.2.1 | RECOMMENDED | implementation, application | "The RECOMMENDED limit for these values is 64 bytes." | psk, psk_id, info, exporter_context, ikm: 64 bytes (RECOMMENDED) | deviates; code `src/hpke/nc_hpke.c:959-961`; doc `include/nc_hpke.h:218-224`, `src/hpke/README.md:253-258`; note not imposed, by decision: the library accepts every length up to table 4, so it can talk to peers that use longer values; callers that must interoperate with implementations that apply the limit keep the values within 64 bytes | deviates; code `src_rust/nc_hpke/src/lib.rs:1369-1373`; doc `src_rust/nc_hpke/src/lib.rs:1751-1757`, `src/hpke/README.md:253-258`; note as in C | deviates; code `src_python/newciphers/hpke/core.py:674-676`; doc `src_python/newciphers/hpke/core.py:857-864`, `src/hpke/README.md:253-258`; note as in C | deviation recorded |
| RFC9180-9.1.1-b | 9.1.1 | SHOULD | application | "Applications that require resistance against key-compromise impersonation SHOULD take extra steps to prevent this attack." | - | caller; doc `include/nc_hpke.h:327-329`, `src/hpke/README.md:166-170` | caller; doc `src_rust/nc_hpke/README.md:19`, `src/hpke/README.md:166-170` | caller; doc `src_python/newciphers/hpke/README.md:19`, `src/hpke/README.md:166-170` | caller documented |
| RFC9180-9.2.3-a | 9.2.3 | MUST NOT | caller | "An ikm input to DeriveKeyPair() (Section 7.1.3) MUST NOT be reused elsewhere, in particular not with DeriveKeyPair() of a different KEM." | an ikm is used once, with one KEM | caller; doc `include/nc_hpke.h:168-170`, `src/hpke/README.md:246-248` | caller; doc `src_rust/nc_hpke/src/lib.rs:1257-1259`, `src_rust/nc_hpke/README.md:19` | caller; doc `src_python/newciphers/hpke/core.py:593-595`, `src_python/newciphers/hpke/README.md:19` | caller documented |
| RFC9180-9.2.3-b | 9.2.3 | MUST NOT | caller | "The randomness used in Encap() and AuthEncap() to generate the KEM shared secret or its encapsulation MUST NOT be reused elsewhere." | ikmE of the deterministic encapsulation is fresh for every call | caller; doc `include/nc_hpke.h:232-235`, `src/hpke/README.md:243-245` | caller; doc `src_rust/nc_hpke/src/lib.rs:1770-1771` | caller; doc `src_python/newciphers/hpke/core.py:869-870` | caller documented |
| RFC9180-9.3-a | 9.3 | SHOULD | application | "The choice of the KDF for HPKE SHOULD be made based on the security level provided by the KEM and, if applicable, by the PSK." | - | caller; doc `src/hpke/README.md:126-140` | caller; doc `src_rust/nc_hpke/README.md:19`, `src/hpke/README.md:126-140` | caller; doc `src_python/newciphers/hpke/README.md:19`, `src/hpke/README.md:126-140` | caller documented |
| RFC9180-9.3-b | 9.3 | SHOULD | application | "The KDF SHOULD at least have the security level of the KEM and SHOULD at least have the security level provided by the PSK." | - | caller; doc `src/hpke/README.md:126-140` | caller; doc `src_rust/nc_hpke/README.md:19`, `src/hpke/README.md:126-140` | caller; doc `src_python/newciphers/hpke/README.md:19`, `src/hpke/README.md:126-140` | caller documented |
| RFC9180-9.5-a | 9.5 | MUST | caller, implementation | "In the PSK and AuthPSK modes, the PSK MUST have at least 32 bytes of entropy and SHOULD be of length Nh bytes or longer." | psklen >= 32 (MUST, entropy); psklen >= Nh (SHOULD) | deviates; code `src/hpke/nc_hpke.c:955`; test `tests/test_hpke.c:771`; doc `include/nc_hpke.h:122-129`, `src/hpke/README.md:186-194`; note the MUST (32 bytes of entropy) is enforced as psklen >= 32; the SHOULD (Nh bytes: 48 for HKDF-SHA384, 64 for HKDF-SHA512 and SHAKE256, TurboSHAKE256) is not, by decision: 32 bytes meet the security level of every suite, and the RFC's own vectors use 32-byte PSKs with HKDF-SHA512 | deviates; code `src_rust/nc_hpke/src/lib.rs:1359`; test `src_rust/nc_hpke/tests/kat.rs:716-720`; doc `src_rust/nc_hpke/src/lib.rs:152-158`, `src/hpke/README.md:186-194`; note as in C: 32 bytes enforced, Nh not, by the same decision | deviates; code `src_python/newciphers/hpke/core.py:668-669`; test `src_python/tests/test_hpke.py:519`; doc `src_python/newciphers/hpke/core.py:71-77`, `src/hpke/README.md:186-194`; note as in C: 32 bytes enforced, Nh not, by the same decision | deviation recorded |
| RFC9180-9.7.1-a | 9.7.1 | MUST | application | "The primary requirement that HPKE imposes on applications is the requirement that ciphertexts MUST be presented to ContextR.Open() in the same order in which they were generated by ContextS.Seal()." | - | caller; doc `include/nc_hpke.h:279-281`, `src/hpke/README.md:177-178` | caller; doc `src_rust/nc_hpke/src/lib.rs:1610-1612`, `src_rust/nc_hpke/README.md:19` | caller; doc `src_python/newciphers/hpke/core.py:750-751`, `src_python/newciphers/hpke/README.md:19` | caller documented |
| RFC9180-9.7.1-b | 9.7.1 | MUST | application | "Applications that allow for multiple invocations of Open() / Seal() on the same context MUST enforce the ordering property described above." | - | caller; doc `include/nc_hpke.h:279-281`, `src/hpke/README.md:177-178` | caller; doc `src_rust/nc_hpke/src/lib.rs:1610-1612`, `src_rust/nc_hpke/README.md:19` | caller; doc `src_python/newciphers/hpke/core.py:750-751`, `src_python/newciphers/hpke/README.md:19` | caller documented |
| RFC9180-9.7.1-c | 9.7.1 | SHOULD | application | "Whatever information is used to determine the ordering of HPKE- encrypted messages SHOULD be included in the associated data passed to ContextS.Seal() and ContextR.Open()." | - | caller; doc `include/nc_hpke.h:269-273`, `src/hpke/README.md:177-178`, `src/hpke/README.md:249-252` | caller; doc `src_rust/nc_hpke/src/lib.rs:1583-1586`, `src_rust/nc_hpke/README.md:19` | caller; doc `src_python/newciphers/hpke/core.py:733-736`, `src_python/newciphers/hpke/README.md:19` | caller documented |
| RFC9180-9.7.1-e | 9.7.1 | MUST | application | "Applications MUST be able to detect when a message has been lost." | - | caller; doc `include/nc_hpke.h:279-281`, `src/hpke/README.md:177-178` | caller; doc `src_rust/nc_hpke/src/lib.rs:1610-1612`, `src_rust/nc_hpke/README.md:19` | caller; doc `src_python/newciphers/hpke/core.py:750-751`, `src_python/newciphers/hpke/README.md:19` | caller documented |
| RFC9180-9.7.1-f | 9.7.1 | MUST | application | "When an unrecoverable loss is detected, the application MUST discard any associated HPKE context." | - | caller; doc `include/nc_hpke.h:279-281`, `src/hpke/README.md:177-178` | caller; doc `src_rust/nc_hpke/src/lib.rs:1610-1612`, `src_rust/nc_hpke/README.md:19` | caller; doc `src_python/newciphers/hpke/core.py:750-751`, `src_python/newciphers/hpke/README.md:19` | caller documented |

## Candidates that are not requirements on the library

Each row says why the statement asks nothing of the library, or which row covers it.

| ID | Section | Kind | Reason |
|---|---|---|---|
| RFC9180-4-b | 4 | MAY | optional KEM interface; the library has it: nc_hpke_deserialize_private_key (include/nc_hpke.h, DeserializePrivateKey) |
| RFC9180-4-c | 4 | limit | explanation: suite_id is implicit (the requirement is RFC9180-4-d) |
| RFC9180-5-a | 5 | limit | description of Open; covered by RFC9180-5.2-c |
| RFC9180-5-b | 5 | limit | concerns applications with several key pairs; nothing for the library to do |
| RFC9180-5-c | 5 | MUST | addressed to authors of future KEM specifications |
| RFC9180-5.1-d | 5.1 | limit | pointer to section 7.2.1; covered by RFC9180-7.2.1-c |
| RFC9180-5.1-e | 5.1 | limit | pointer to section 7.2.1; covered by RFC9180-7.2.1-c |
| RFC9180-5.1-f | 5.1 | limit | security property (key-compromise impersonation); the caller rule is RFC9180-9.1.1-b |
| RFC9180-5.1-g | 5.1 | advice | security property of the PSK modes; no requirement |
| RFC9180-5.1-h | 5.1 | limit | explanation: algorithm identifiers are implicit |
| RFC9180-5.1.2-a | 5.1.2 | advice | assumption about provisioning of psk and psk_id; no requirement |
| RFC9180-5.1.3-a | 5.1.3 | limit | security property of the Auth mode; no requirement |
| RFC9180-5.1.3-b | 5.1.3 | advice | advice to applications on the content of info; info is passed through unchanged |
| RFC9180-5.2-a | 5.2 | advice | motivation for the context state; covered by RFC9180-5.2-b and -5.2-h |
| RFC9180-5.2-g | 5.2 | limit | the ordering duty of applications; covered by RFC9180-9.7.1-a |
| RFC9180-5.2-i | 5.2 | limit | explains the pseudocode; covered by RFC9180-5.2-h |
| RFC9180-5.3-b | 5.3 | MUST | addressed to authors of future KDF specifications |
| RFC9180-5.3-c | 5.3 | limit | pointer to section 7.2.1; covered by RFC9180-7.2.1-c |
| RFC9180-5.3-d | 5.3 | limit | pointer to section 7.2.1; covered by RFC9180-7.2.1-c |
| RFC9180-7.1.2-a | 7.1.2 | limit | assumption about the integer representation of private keys; no requirement |
| RFC9180-7.1.2-c | 7.1.2 | advice | explanation for X25519 and X448; the requirement is RFC9180-7.1.2-d |
| RFC9180-7.1.2-f | 7.1.2 | limit | explanation (clamped values are never 0 mod order); the requirement is RFC9180-7.1.2-e |
| RFC9180-7.1.5-b | 7.1.5 | MUST | addressed to authors of future KEM specifications |
| RFC9180-7.1.5-c | 7.1.5 | MUST | addressed to authors of future KEM specifications |
| RFC9180-7.2.1-a | 7.2.1 | limit | explanation of table 4; covered by RFC9180-7.2.1-c |
| RFC9180-7.2.1-b | 7.2.1 | limit | introduces table 4; covered by RFC9180-7.2.1-c |
| RFC9180-7.2.1-d | 7.2.1 | limit | caption of table 4 (RFC9180-7.2.1-c) |
| RFC9180-7.2.1-e | 7.2.1 | limit | comment on table 4; no requirement |
| RFC9180-7.2.1-f | 7.2.1 | MUST | addressed to authors of future KDF specifications |
| RFC9180-7.2.1-h | 7.2.1 | limit | derivation of table 4; no requirement |
| RFC9180-8.1-a | 8.1 | advice | advice to applications on info versus aad |
| RFC9180-8.1-b | 8.1 | advice | advice to applications on info versus aad |
| RFC9180-8.1-c | 8.1 | advice | advice to applications on info versus aad |
| RFC9180-8.1-d | 8.1 | advice | concerns implementations that expose only single-shot APIs; this library also has the context API (include/nc_hpke.h, Setup functions) |
| RFC9180-8.2-a | 8.2 | limit | description of fallible APIs; every function returns an error code |
| RFC9180-8.2-b | 8.2 | limit | list of errors; MessageLimitReachedError is RFC9180-5.2-d |
| RFC9180-8.2-c | 8.2 | limit | description of implicit errors; no requirement |
| RFC9180-8.2-d | 8.2 | limit | leaves the handling of DeriveKeyPairError to the implementation; the library returns NC_HPKE_ERR_KEY (RFC9180-7.1.3-c) |
| RFC9180-8.2-e | 8.2 | advice | advice to applications on error handling |
| RFC9180-9.1.1-a | 9.1.1 | limit | security analysis; the caller rule is RFC9180-9.1.1-b |
| RFC9180-9.1.2-a | 9.1.2 | limit | security analysis; no requirement |
| RFC9180-9.1.2-b | 9.1.2 | limit | security analysis; no requirement |
| RFC9180-9.1.3-a | 9.1.3 | advice | security analysis; no requirement |
| RFC9180-9.1.3-b | 9.1.3 | limit | security analysis; no requirement |
| RFC9180-9.2-a | 9.2 | MUST | requirement on KEM designs; the three DHKEMs are those of the RFC |
| RFC9180-9.2-b | 9.2 | MUST | requirement on KEM designs; met by the DHKEMs of the RFC (vectors, RFC9180-4-d) |
| RFC9180-9.4-a | 9.4 | MUST | requirement on AEAD designs; the three AEADs are those of the RFC |
| RFC9180-9.5-b | 9.5 | limit | security analysis of the PSK modes; the rule is RFC9180-9.5-a |
| RFC9180-9.5-c | 9.5 | advice | consequence for the choice of a PSK; covered by RFC9180-9.5-a |
| RFC9180-9.6-a | 9.6 | MUST | addressed to future KEM instantiations |
| RFC9180-9.6-b | 9.6 | advice | advice to KEM designers |
| RFC9180-9.6-c | 9.6 | MUST | requirement on KEM designs (domain separation inside the KEM); the DHKEMs use the labels of section 4 (RFC9180-4-d) |
| RFC9180-9.6-d | 9.6 | limit | explanation of the label "HPKE-v1" |
| RFC9180-9.7.1-d | 9.7.1 | limit | leaves the ordering scheme to the application |
| RFC9180-9.7.5-a | 9.7.5 | limit | security consequence of bad ephemeral randomness; the library draws it from nc_randombytes |
| RFC9180-9.7.6-a | 9.7.6 | advice | advice to applications (padding); documented in src/hpke/README.md, section What HPKE does not provide |
| RFC9180-9.8-a | 9.8 | limit | security property of bidirectional use; no requirement |
| RFC9180-10-a | 10 | advice | message encoding is the application's; the library returns enc and ciphertext separately |
| RFC9180-10-b | 10 | limit | example for RFC9180-10-a |
| RFC9180-10-c | 10 | advice | concerns AEAD APIs with separate tags; nc_aead returns ciphertext \|\| tag (include/nc_hpke.h, ContextS.Seal) |

## Findings

No open findings. The first version of this matrix (pull request 28, code `92137a1`) had five;
they were decided and fixed in the pull request `hpke-conformance-fixes`, as follows.

## Resolved findings

### Resolved F1: the PSK length of Nh bytes is recommended, not enforced

- **Rows:** RFC9180-5.1.2-b, RFC9180-5.1.4-a, RFC9180-9.5-a; now `deviation recorded`.
- **Decision:** the minimum stays 32 bytes for every KDF. It implements the MUST (at least 32
  bytes of entropy); 256 bits meet the security level of every suite; a minimum of Nh would
  refuse the RFC's own vectors (16 of the 32 PSK vectors in `tests/kat/hpke/rfc9180_cfrg.txt`
  use a 32-byte PSK with HKDF-SHA512), and section 9.5 itself says "Using a PSK longer than 32
  bytes but shorter than Nh bytes is permitted." Recorded, with the SHOULD quoted, in
  `include/nc_hpke.h:122-129`, `src_rust/nc_hpke/src/lib.rs:152-158`,
  `src_python/newciphers/hpke/core.py:71-77` and `src/hpke/README.md:186-194`.

### Resolved F2: the RECOMMENDED 64-byte limit was neither applied nor recorded

- **Row:** RFC9180-7.2.1-g; now `deviation recorded`.
- **Decision:** no 64-byte limit: the library accepts every length up to table 4, so it can
  talk to every peer, and a limit would only remove capability. The recommendation is quoted
  and the advice to callers that must interoperate with implementations applying it (keep psk,
  psk_id, info and exporter_context within 64 bytes) is in `include/nc_hpke.h:218-224`,
  `src_rust/nc_hpke/src/lib.rs:1751-1757`, `src_python/newciphers/hpke/core.py:857-864` and
  `src/hpke/README.md:253-258`.

### Resolved F3: the SHA-256 ikm limit differed between the ports and had no negative test

- **Row:** RFC9180-7.2.1-c; now `conformant`.
- **Fix:** the `ikm` limit (2^61 - 84 bytes) is checked in the one function every DHKEM
  derivation goes through, before the input is read: `dhkem_derive` in C
  (`src/hpke/nc_hpke.c:532`) and Rust (`src_rust/nc_hpke/src/lib.rs:952`), as Python already
  did (`src_python/newciphers/hpke/core.py:419`). `nc_hpke_kem_encap_derand` and Rust
  `kem_encap_derand` therefore refuse a longer `ikmE` too; the separate checks in DeriveKeyPair
  and the deterministic setup were removed. New C test `test_input_limits`
  (`tests/test_hpke.c:1132-1156`): one byte above each HKDF-SHA256 limit (ikm, ikmE, info, psk,
  psk_id, exporter_context) is refused, with a 64-byte buffer, for P-256 and X25519. Before the
  fix the `nc_hpke_kem_encap_derand` case read past the buffer and the test crashed.

### Resolved F4: two caller duties were not documented

- **Rows:** RFC9180-9.2.3-a (no reuse of ikm) and RFC9180-9.7.1-c (ordering information in the
  associated data); now `caller documented`, with the RFC text quoted in the header, the Rust
  and Python API documentation and `src/hpke/README.md:246-252`.

### Resolved F5: Rust applied the SHA-256 ikm limit also to the ML-KEM and hybrid KEMs

- **Outside the table** (draft-ietf-hpke-pq-05, not audited here).
- **Draft:** draft-ietf-hpke-pq-05 (text SHA-256
  `c3afa3981c7e2aacac4912a8b58eca14a92a10c66c4fd4e9ff078195a1ac9c5d`) section 3: "The HPKE
  DeriveKeyPair function uses the SHAKE256 KDF", `dk = SHAKE256.LabeledDerive(ikm,
  "DeriveKeyPair", "", 64)`; section 4: `seed = SHAKE256.LabeledDerive(ikm, "DeriveKeyPair",
  "", 32)`. SHAKE256 has no input limit, so no limit applies to these KEMs.
- **Fix:** C (no hash for these KEMs, `src/hpke/nc_hpke.c:40-46`) and Python already had no
  limit. Rust now applies it only to the DHKEMs with HKDF-SHA256 (`ikm_too_long`,
  `src_rust/nc_hpke/src/lib.rs:546-548`); tests over every KEM:
  `src_rust/nc_hpke/src/lib.rs:1994-2015` and `src_python/tests/test_hpke.py:395-409`.

## Not checked

- Nothing was built or run for this matrix; every verdict is by reading the cited lines. The
  tests cited were not run for it (they are part of the normal C, Rust and Python suites).
- The post-quantum specifications (draft-ietf-hpke-pq-05, draft-ietf-hpke-hpke-05, RFC 9861) and
  the requirements they add or change for the ML-KEM and hybrid KEMs and the one-stage KDFs.
- RFC 7748, SP 800-56A and SEC 1, to which section 7.1.4 delegates the details of validation:
  the rows cite the validation code of `nc_x25519` and `nc_ecdh` and its tests, not an audit of
  those modules against their own specifications.
- The OpenSSL provider and the rustls provider, which use `nc_hpke` only indirectly.
- Whether the reading of a sentence is the one the authors meant: the matrix makes the reading
  visible (Party, Limit, notes), it does not validate it.

<!-- anchors v1
include/nc_hpke.h:122-129 567e372bd6ad266a 1f2583148b088ef2
include/nc_hpke.h:168-170 12e8759da15c40ff 866bdf19b29643eb
include/nc_hpke.h:218-224 9054742879e88927 65ff1d87d455815f
include/nc_hpke.h:232-235 068b786216e35a09 931fefede31d176f
include/nc_hpke.h:264-265 117fee001d2f1ced 7d17391ad4e55cea
include/nc_hpke.h:269-273 26e6667a26e8a9cb fb884f6610f7d92a
include/nc_hpke.h:279-281 199c83d83ba5a25f bb15306f9a3249fe
include/nc_hpke.h:327-329 2e3c0b7cab1832b6 7d5a355c29a6ca2b
include/nc_hpke.h:34-37 de1e959dc1256ada c93f70f5ce534a78
include/nc_hpke.h:9-11 e6284c16893ea28e c55d923e812f208b
src/ecdh/ecdh_curve.inc:340 1a6c2b2f5123f4c0 c173f569d6757e34
src/ecdh/ecdh_curve.inc:413 314dcd7c6ce8bcb8 4f0eabfb48db8fe1
src/ecdh/ecdh_curve.inc:430-433 50f34ed8ed54814b 4ddc9c9f33a2d2f4
src/ecdh/ecdh_curve.inc:437-440 919cdc943bb9b48f 29c2e8691b14907f
src/hpke/README.md:126-140 00e20580ce88a816 178cbe7076a160d0
src/hpke/README.md:166-170 d571e4493cbedb4c 77974adfbbc34037
src/hpke/README.md:177-178 7a1bb5e7053dd5ae a530c0157d1cb3a7
src/hpke/README.md:186-194 6813cce2c3c832a8 ad8b788c9c3c2cce
src/hpke/README.md:209-210 02b8d46e9900e767 1920d9c45acd49da
src/hpke/README.md:211-215 c8e34be26890b084 94529625a8b8cd56
src/hpke/README.md:23 ce391d3ec0f44da4 ddeaacac13342ee7
src/hpke/README.md:243-245 75a1b6e7d034e24a 22c01be029805728
src/hpke/README.md:246-248 4ce7e8126b09bc05 98634c9b7c8b053f
src/hpke/README.md:246-252 c383d2d6dca46c14 54e2b4d8f06757da
src/hpke/README.md:249-252 3182bc61440b476d b9702294b1962179
src/hpke/README.md:253-258 eff89b94210f456c 55e2dec7d8606990
src/hpke/README.md:35-38 4b7c7413db9e92f7 ebddbc5f4e904936
src/hpke/nc_hpke.c:100 04c313e0f459d9ec 1ceb8ab2ea1d619f
src/hpke/nc_hpke.c:1084-1085 aaee92ef095fb33e f1083f5feaaa5556
src/hpke/nc_hpke.c:1094 750c03c94a576f0d 838a216be3286b03
src/hpke/nc_hpke.c:1194 f2c8c7a9e08dd251 2b61ee63a4b6b494
src/hpke/nc_hpke.c:1196 bb96065d7e5999bd 8ce0dcac381cfcb8
src/hpke/nc_hpke.c:1224 af6357f7780d335f baa945e61a6f9043
src/hpke/nc_hpke.c:1226 bb96065d7e5999bd f917a3f7b915347d
src/hpke/nc_hpke.c:1227 ea8406b62d002ace 5661d2521111a40a
src/hpke/nc_hpke.c:1241 4704a0cab7779019 2b775be78fb771f5
src/hpke/nc_hpke.c:1265 812e2ac804ce0aa3 24f3fa26891aa344
src/hpke/nc_hpke.c:1266 65052e0090ea2370 df1594ae9fbf1fa3
src/hpke/nc_hpke.c:127-131 a5e1f2342af01ae3 52b8b1e91b2ace84
src/hpke/nc_hpke.c:146-160 fab25ab45561044b eb9c60e7c6d19f1e
src/hpke/nc_hpke.c:197 61d23dafbd10e10f 8f3e323645e51a3a
src/hpke/nc_hpke.c:37-39 44e3b783e48ee350 b89128ff0588f7c7
src/hpke/nc_hpke.c:40-46 33c3800ca0b21dc2 2837873059b9e1c5
src/hpke/nc_hpke.c:424-425 2de9cf12e8bb2433 5be46e6c6cf5fd0e
src/hpke/nc_hpke.c:442 d819e0019b9147ce 171e45d4e8505df7
src/hpke/nc_hpke.c:528 06ea4f954db5b66b fda4a0f88db78f07
src/hpke/nc_hpke.c:532 22e31d06550b3233 034f6457c0efbd29
src/hpke/nc_hpke.c:540 be5b0f34b7efe841 adb511606ff75e06
src/hpke/nc_hpke.c:544-545 8b0ff4ed46d663c1 5531d4b2bceb514b
src/hpke/nc_hpke.c:544-558 644b92595f0073d9 6bd4d10d95e8d595
src/hpke/nc_hpke.c:554 2a7bb64340285b84 54a3e42e90abcc5c
src/hpke/nc_hpke.c:599 48d958d70a15c9d7 bbb986e9d7363622
src/hpke/nc_hpke.c:618 428a9891e9a210f8 b08fafdd7e70ef86
src/hpke/nc_hpke.c:621 ab6daab2ce9b017a 87c971909b9d6bf6
src/hpke/nc_hpke.c:650 f1058daaadcc8074 c3fcdb9e12933f14
src/hpke/nc_hpke.c:815-816 0161900485660bae c3d2efbf18fa673e
src/hpke/nc_hpke.c:831-832 2f4446aa17cb9049 63221f5c0a23c968
src/hpke/nc_hpke.c:952 7db060ac4dd9110c 045ed584d08a9acb
src/hpke/nc_hpke.c:953 a8d6854a10ef090d 33c622b3e1490087
src/hpke/nc_hpke.c:954 4cd156b7fc4b5931 bf97e121f3058bbf
src/hpke/nc_hpke.c:955 7e40e52a51d21c5e 60e6295ee620936b
src/hpke/nc_hpke.c:959-961 102d2754c6e87d50 4431f3182266dcf4
src_python/newciphers/ecdh/core.py:231 b2fca13a2358d457 51cd9934cdccf477
src_python/newciphers/ecdh/core.py:59 ec4a1b8c152343fc 3996862342b8ba73
src_python/newciphers/hpke/README.md:19 4944e9e3191c0c67 3bf3a43613130fb9
src_python/newciphers/hpke/README.md:33 3411da2edee665c4 b519a989b067805c
src_python/newciphers/hpke/README.md:59-61 a19de60bf9ecf7e4 197e34a4871cb3e2
src_python/newciphers/hpke/core.py:117-118 8fdcf86c12b768dd 00eb02a00364a0bc
src_python/newciphers/hpke/core.py:178-182 05ddb073f8a63b95 8b734a944364040d
src_python/newciphers/hpke/core.py:185-189 cc699eea9d1d7d0c 6ff4e4f8949a3613
src_python/newciphers/hpke/core.py:247-248 7bdf88ed5d8af2bc d7d77a52fbb5e6d8
src_python/newciphers/hpke/core.py:295 4ad3197192f65bf8 56e4755f637c360e
src_python/newciphers/hpke/core.py:417 d7423c6fed38fe8e 291959ae9f81cf81
src_python/newciphers/hpke/core.py:419 1ac5012d6fbb678a f8294b3cd130fb4b
src_python/newciphers/hpke/core.py:421 83a92155f61e3971 6200323aa7f19f6b
src_python/newciphers/hpke/core.py:423 d324ec2de8f613b5 84c6309d0df2877b
src_python/newciphers/hpke/core.py:425 6c1577cebd9dc828 32c1fa91551f55fc
src_python/newciphers/hpke/core.py:425-432 c92917e81b5e2687 9c1eb5fd630d569c
src_python/newciphers/hpke/core.py:429 6f19c3e5c30e7e6f ad35f1c44b9ca834
src_python/newciphers/hpke/core.py:432 7c69dcd96661f9b5 6b9e5e86b369a37b
src_python/newciphers/hpke/core.py:442 db75971ab39bf57b 0f6e924fb8d0db9a
src_python/newciphers/hpke/core.py:451 15cdcc7d1f74abe2 552ccf8162c250b6
src_python/newciphers/hpke/core.py:454 77aef7122673bd9d 12069f59f4d72e8d
src_python/newciphers/hpke/core.py:490 d7423c6fed38fe8e 3b1f080dd05e323b
src_python/newciphers/hpke/core.py:555 5400ca3aa94711a3 eb3cfde3d6e2e4c9
src_python/newciphers/hpke/core.py:573 da40397cf633df7d 6cfffcc4cb218f72
src_python/newciphers/hpke/core.py:578-581 86cb0b09f4c5ab81 9089cf68897571e3
src_python/newciphers/hpke/core.py:593-595 49d37df6e08d8868 6f1e57557f82f840
src_python/newciphers/hpke/core.py:664-665 260d1f40541f109b 4c4ba662f9398a5c
src_python/newciphers/hpke/core.py:666-667 cd3a4134ff7de333 068036a76c50f8d1
src_python/newciphers/hpke/core.py:668-669 b5824f569f437b8b 00bac91f35bbb099
src_python/newciphers/hpke/core.py:674-676 80a4b288f04b5ca3 5e135d684b4a6c43
src_python/newciphers/hpke/core.py:71-77 5bd76757b578be53 ddab39a019ea0be8
src_python/newciphers/hpke/core.py:723-724 ac9ca8413b0e1c0e 6e9f7c10dc0a6907
src_python/newciphers/hpke/core.py:727-728 550a87b235ee96f7 a389db66eac19897
src_python/newciphers/hpke/core.py:733-736 2a485061944ed5fa d5c4270122e72284
src_python/newciphers/hpke/core.py:750-751 95f1abb66781d56f a8fdb4db7d260b63
src_python/newciphers/hpke/core.py:760-761 4d0081562bfee7b0 3081eee04b54ddc8
src_python/newciphers/hpke/core.py:774 d8d0a4b80e35edd9 c7dcb5e119274bc2
src_python/newciphers/hpke/core.py:786-787 af3a4537465a4a07 590da57d25b3f7d3
src_python/newciphers/hpke/core.py:831-833 bed7c1fae012129a bed52190fb50c733
src_python/newciphers/hpke/core.py:846 95ab525e06d9c095 7a47dc7da3cc7b27
src_python/newciphers/hpke/core.py:857-864 04c9670466399205 e52a7d172685c83b
src_python/newciphers/hpke/core.py:869-870 ecbbdd3c2b6d29af 78ef84a0e0c5dfda
src_python/newciphers/hpke/core.py:99 3325c896da62be10 1e0df88530e423ca
src_python/tests/test_hpke.py:199 b46ffdd28b0fd31f 3b783fd998710308
src_python/tests/test_hpke.py:244-246 1b8816bb4da44131 f0e29ef65b113216
src_python/tests/test_hpke.py:347 75f57aa0279be04c 2db3d2d691db9455
src_python/tests/test_hpke.py:395-409 14534a88e434acb8 9846e1667307b39a
src_python/tests/test_hpke.py:514 eaf8dcc7bb86cc10 98cb7d71a0a4135c
src_python/tests/test_hpke.py:515 a72176af0b1762da 6eb12b77a438e16c
src_python/tests/test_hpke.py:516-518 d29cb86580c9e48e 8f95b5736267cbea
src_python/tests/test_hpke.py:519 6ab1293c4b65d1d9 588696c11e8691f5
src_python/tests/test_hpke.py:538-539 af984de5a392bf3b c70eb81b6f94a517
src_python/tests/test_hpke.py:542 ced4db492c50f646 5cc7f5b958d1bf15
src_python/tests/test_hpke.py:544 fd356c38baf5e463 74cf189f830caf3e
src_python/tests/test_hpke.py:548-550 3e9bc7517dd76a17 2886b53d0dd901d4
src_python/tests/test_hpke.py:560-562 fe4e0f5efb3d82ba bdd59546aa60f883
src_python/tests/test_hpke.py:587-591 17ac4b41738bbd09 1cb308680cc91978
src_python/tests/test_hpke.py:595 9bfc608f0aae4b64 e067f63b990811fa
src_python/tests/test_hpke.py:595-597 68d6563f2c65c9ee c435f21f061872a5
src_python/tests/test_hpke.py:595-600 5ecd92182104909b c82aece7ec40642c
src_python/tests/test_hpke.py:602-604 46a1bffff8d656e8 242479ba10f98650
src_rust/nc_ecdh/src/curve.rs:268 f357ab4a83444d68 125face432748f0f
src_rust/nc_ecdh/src/curve.rs:394-398 fe4e7564caf3eb85 b2826ca61acfef42
src_rust/nc_hpke/README.md:19 2cde4d0007ae6b8e 524fb8966366eb0d
src_rust/nc_hpke/README.md:44 023a86cc3100747e 5e05a722208a7953
src_rust/nc_hpke/src/lib.rs:1038 afe989b59ada2597 a01712f6aa60728f
src_rust/nc_hpke/src/lib.rs:1058 da663454107ad2b3 de6c7c47ec4abd2e
src_rust/nc_hpke/src/lib.rs:1063 6486c8e999a9febb d16fdff0b77d04f4
src_rust/nc_hpke/src/lib.rs:1083 7e160c018ddf60fb 9fd7869a3628aabf
src_rust/nc_hpke/src/lib.rs:1240 268b77b55b060b80 76949df96ea00930
src_rust/nc_hpke/src/lib.rs:1247-1249 b26c1feb9df41378 4942098a68da5252
src_rust/nc_hpke/src/lib.rs:1257-1259 2a8bb73f953422b1 2b27139603431c20
src_rust/nc_hpke/src/lib.rs:1356 a916fe47bd9842ce a752cab6212e662b
src_rust/nc_hpke/src/lib.rs:1359 520e28d8f35c380d f8e21e97038adf22
src_rust/nc_hpke/src/lib.rs:1369-1373 66767baa7128d5d1 c6d8470cbaea7e18
src_rust/nc_hpke/src/lib.rs:152-158 61ed390fcd1513e8 899e00c3181ca24e
src_rust/nc_hpke/src/lib.rs:1583-1586 287a31040051212d f1116763dc14e2ab
src_rust/nc_hpke/src/lib.rs:1588 f3d535972ec73c71 1bd07ac7858a2037
src_rust/nc_hpke/src/lib.rs:1594 c12d2f5e131fb5ef 708f1af50204c6aa
src_rust/nc_hpke/src/lib.rs:1610-1612 2cf09c2ebec8c95b f72cba7d4f727fcd
src_rust/nc_hpke/src/lib.rs:1614 3f7f6fa17fc1c263 4473c5b524a8ce88
src_rust/nc_hpke/src/lib.rs:1620 c12d2f5e131fb5ef 708f1af50204c6aa
src_rust/nc_hpke/src/lib.rs:1623 31979890f57d8834 94a616662c6357fa
src_rust/nc_hpke/src/lib.rs:1634-1635 ab3b700d7299dc44 a0faba18552809b5
src_rust/nc_hpke/src/lib.rs:1648 4a05155648c231bb ca100399c58d52f1
src_rust/nc_hpke/src/lib.rs:1649 8be73ccda496cb03 bea851f945cad433
src_rust/nc_hpke/src/lib.rs:1702-1704 89f78a2b5aba13ce 17ed9f9928402c89
src_rust/nc_hpke/src/lib.rs:1732 9850c94ca246b9c7 f83a480b898e09a5
src_rust/nc_hpke/src/lib.rs:1751-1757 99a39b37430fdece edfeff44ae200b37
src_rust/nc_hpke/src/lib.rs:1770-1771 5649b004c3125581 01709840a940307c
src_rust/nc_hpke/src/lib.rs:1994-2015 9b79b51b5c9d62af 8df63688b5f1f183
src_rust/nc_hpke/src/lib.rs:2039 d1bbe37ebf042d8b eb4181cffbebc46f
src_rust/nc_hpke/src/lib.rs:2041 cdeab2ffdb4a27db 884bcdae3ca32fa0
src_rust/nc_hpke/src/lib.rs:481-482 a3d97010073e8932 4b9a4e0b33469494
src_rust/nc_hpke/src/lib.rs:516-525 46712b2a490b4ea5 7ad183a57a1e0899
src_rust/nc_hpke/src/lib.rs:536-540 6f0b302736433dd3 d831e7f3389c6226
src_rust/nc_hpke/src/lib.rs:546-548 a70dbd7ee1cce16e bc11e5e950ceec5b
src_rust/nc_hpke/src/lib.rs:585 f03bc6bc459b4f9e 4fb6867fc50a3aef
src_rust/nc_hpke/src/lib.rs:841-842 c6f940b3c73f1446 fff94c22da2ed1f2
src_rust/nc_hpke/src/lib.rs:856-857 7331e9e7727695c2 0cf807a11ae4ec75
src_rust/nc_hpke/src/lib.rs:952 537a999d0135333b b36690049ab7eaa7
src_rust/nc_hpke/src/lib.rs:960 efefc1f5ba76af66 1b2fb291d65be044
src_rust/nc_hpke/src/lib.rs:962 35c98484a85962cb 3d7c5614b98a1930
src_rust/nc_hpke/src/lib.rs:966 8a55e6aa3b873d0f ecf87e46c4273c4a
src_rust/nc_hpke/src/lib.rs:966-980 32b365b9a54451f6 26fe1f3ee607515f
src_rust/nc_hpke/src/lib.rs:976 6191060027f7dcf5 038102891f0fb9ca
src_rust/nc_hpke/src/lib.rs:980 78c9fe0a659f2386 422468f7c0d09ca5
src_rust/nc_hpke/tests/kat.rs:1030 61f79fad6f41ab18 2402a0b3d466aa79
src_rust/nc_hpke/tests/kat.rs:236 f03367118be9c481 975906e2d1206b0a
src_rust/nc_hpke/tests/kat.rs:355 d8b32e7573fc530f c74e5d304026137c
src_rust/nc_hpke/tests/kat.rs:361 d8b32e7573fc530f 34f65a4ecff5d9d4
src_rust/nc_hpke/tests/kat.rs:693-697 bbe345b2b850c1f0 a98b314ab14cbd78
src_rust/nc_hpke/tests/kat.rs:698-702 f3d537e5364de466 39c9d043e081c7fb
src_rust/nc_hpke/tests/kat.rs:703-714 85e3d9088e5d8ecb 36b8c8cfb66b448a
src_rust/nc_hpke/tests/kat.rs:716-720 49b932602ece7ad0 f12c588f9d6f9864
src_rust/nc_hpke/tests/kat.rs:764-768 e7dbd884b67453e1 ed99212447883382
src_rust/nc_hpke/tests/kat.rs:772 f1736dae7fa963d5 8dc6ec9c46d05048
src_rust/nc_hpke/tests/kat.rs:774 e4106b80206a0976 88d6459b61af1024
src_rust/nc_hpke/tests/kat.rs:778-781 1be7474a96dc00e8 ce63463b70ea0464
src_rust/nc_hpke/tests/kat.rs:859-869 2de47d993cdca06c b21836b9f17d3757
src_rust/nc_hpke/tests/kat.rs:877 8b1276e4431a6021 7b71d617ae42cb13
src_rust/nc_hpke/tests/kat.rs:877-882 aaddd6e83e8badf7 c2c24a2d40b51825
src_rust/nc_hpke/tests/kat.rs:877-891 5428d3379c8ea04d 95659c1ec4f40792
src_rust/nc_hpke/tests/kat.rs:893-901 9111827f39f1698c 8b6880d8f2a234a2
tests/test_hpke.c:1006 6114f03eb213d6f0 9075c4f1f2fa79ce
tests/test_hpke.c:1020 ad466e268634ac6a 44c94dbaf6e85153
tests/test_hpke.c:1044 6114f03eb213d6f0 5345dbce637d32a9
tests/test_hpke.c:1132-1138 abfe0966d8fcab33 2cb8fe5580f51068
tests/test_hpke.c:1132-1156 9fcee0e066927436 e469669d119fec3c
tests/test_hpke.c:1141-1151 6309da0c479abeff 7f6cc48c76d89e96
tests/test_hpke.c:1155-1156 87f6a4b8d087ac30 a582507bc8a917d8
tests/test_hpke.c:1617 2e14e15e8aa28e1e 5fc8642b35001ecc
tests/test_hpke.c:492 74cdb241165f4a3b 1ffae82eb49450b9
tests/test_hpke.c:497 daa148be41cfcaee 240c99665687ead2
tests/test_hpke.c:576-577 a0edc4cb420969c7 08e7e884dc3bf76f
tests/test_hpke.c:760 7850296e2870c7ef 15ac2464b3d14a39
tests/test_hpke.c:762 4d44065fae4bad6f f53addfa9a1cedcd
tests/test_hpke.c:764 fe330e2a1290c6c8 735cb1942b7b6b59
tests/test_hpke.c:766 d109dfb2a189e1ec 0f07a3cdc6d0d8bf
tests/test_hpke.c:769 cf833dff2641bbc8 13338e5eb1f225bc
tests/test_hpke.c:771 5e19b9a04f0fd217 a1307e1f87365ca0
tests/test_hpke.c:796 ef858f1b98687cdf b1446103e2022684
tests/test_hpke.c:799 cc1bae22848d288a 128590b1d01afec3
tests/test_hpke.c:805 cbb8b4b9aa7bb362 ba8dab74873c2c7d
tests/test_hpke.c:807 f4cf90e922399fc4 3a75fbb748fa5f12
tests/test_hpke.c:813-815 c1a345e5e6bcbe55 6be05f601c7e9fcb
tests/test_hpke.c:828-834 c2a117bd28d3ba30 da9c12016262fa09
tests/test_hpke.c:887-893 e1f05e577a61469e 55e7e7f3ea258178
tests/test_hpke.c:904 de27040d7d1d681f 50b855a6787d200a
tests/test_hpke.c:904-906 747f15396a24c17f 8acc25a08836ca6e
tests/test_hpke.c:904-914 588950359f8a6d9a cd94a3fbb4a80b98
tests/test_hpke.c:916 beaae4c0ab1011f6 809cbbedd373b977
tests/test_hpke.c:919 c1b8bb7129831431 6d696391c21210f2
-->
