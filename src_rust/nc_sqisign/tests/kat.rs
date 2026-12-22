//! Known-answer tests against the NIST-style `.rsp` files in `tests/kat/sqisign/` (complete copies of the
//! upstream `PQCsignKAT_*.rsp` files, 100 vectors per level; `sm` = signature || message).
//!
//! Through the public API this file checks: verification of all 100 vectors per level, bit-exact key
//! generation and signing (the NIST AES-256 CTR_DRBG is seeded with the `seed` of the vector, exactly like
//! `tests/test_sqisign.c`; 100 / 50 / 30 vectors for lvl1 / lvl3 / lvl5 by default, all 100 with
//! `NC_FULL_KAT=1`), rejection of modified and malformed inputs and wrong lengths, clean failure of signing
//! with malformed secret keys and of a failing randomness source, concurrent use from several threads, a
//! bound on the stack needed, and round trips with the system RNG (same pattern as the C test).
#![cfg(all(feature = "lvl1", feature = "lvl3", feature = "lvl5", feature = "sign"))]

/// One vector of a `.rsp` file.
#[allow(dead_code)]
pub struct KatVector {
    pub count: usize,
    /// 48-byte seed of the NIST AES-256 CTR_DRBG
    pub seed: Vec<u8>,
    pub msg: Vec<u8>,
    pub pk: Vec<u8>,
    pub sk: Vec<u8>,
    /// signature || message
    pub sm: Vec<u8>,
}

/// Parses a `.rsp` file (`key = value` lines; a `count` line starts a new vector).
pub fn parse_rsp(text: &str) -> Vec<KatVector> {
    let mut out: Vec<KatVector> = Vec::new();
    for line in text.lines() {
        let Some((key, val)) = line.trim().split_once(" = ") else {
            continue;
        };
        let val = val.trim();
        if key == "count" {
            out.push(KatVector {
                count: val.parse().expect("count"),
                seed: vec![],
                msg: vec![],
                pk: vec![],
                sk: vec![],
                sm: vec![],
            });
            continue;
        }
        let cur = out.last_mut().expect("field before the first count line");
        match key {
            "seed" => cur.seed = nc_common::hex::decode(val),
            "msg" => cur.msg = nc_common::hex::decode(val),
            "pk" => cur.pk = nc_common::hex::decode(val),
            "sk" => cur.sk = nc_common::hex::decode(val),
            "sm" => cur.sm = nc_common::hex::decode(val),
            // "mlen" / "smlen" are implied by the lengths of msg / sm (checked by the tests)
            _ => {}
        }
    }
    out
}

pub fn load_kats(file: &str) -> Vec<KatVector> {
    let path = format!(
        "{}/../../tests/kat/sqisign/{}",
        env!("CARGO_MANIFEST_DIR"),
        file
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {path}: {e}"));
    let v = parse_rsp(&text);
    assert!(!v.is_empty(), "no vectors in {path}");
    v
}

/// Number of vectors for the (slow) keygen + sign reproduction: `default`, or all with `NC_FULL_KAT=1`.
pub fn sign_kat_count(default: usize, available: usize) -> usize {
    if std::env::var("NC_FULL_KAT")
        .map(|v| v == "1")
        .unwrap_or(false)
    {
        available
    } else {
        default.min(available)
    }
}

macro_rules! verify_tests {
    ($name:ident, $m:ident, $file:literal, $pk:literal, $sk:literal, $sig:literal, $rounds:literal,
     $fp:literal, $resp:literal, $kats:literal, $step:literal) => {
        mod $name {
            use super::*;
            use nc_sqisign::$m as ps;

            #[test]
            fn sizes() {
                assert_eq!(ps::PUBLICKEYBYTES, $pk);
                assert_eq!(ps::SECRETKEYBYTES, $sk);
                assert_eq!(ps::BYTES, $sig);
            }

            #[test]
            fn kat_verify() {
                let kats = load_kats($file);
                for v in &kats {
                    assert_eq!(v.seed.len(), 48);
                    assert_eq!(v.pk.len(), ps::PUBLICKEYBYTES);
                    assert_eq!(v.sk.len(), ps::SECRETKEYBYTES);
                    assert_eq!(v.sm.len(), ps::BYTES + v.msg.len());
                    let (sig, msg) = v.sm.split_at(ps::BYTES);
                    assert_eq!(msg, &v.msg[..]);
                    assert!(
                        ps::verify(sig, msg, &v.pk),
                        "{} count {}: KAT signature rejected",
                        $file,
                        v.count
                    );
                }
            }

            /// Key generation and signing reproduce pk, sk and the signature of every vector bit for bit.
            #[test]
            fn kat_keygen_sign() {
                let kats = load_kats($file);
                assert_eq!(
                    kats.len(),
                    100,
                    "{}: the upstream file has 100 vectors",
                    $file
                );
                let n = sign_kat_count($kats, kats.len());
                for v in &kats[..n] {
                    let seed: [u8; 48] = v.seed.as_slice().try_into().expect("48-byte seed");
                    nc_common::set_randombytes_nist_drbg(&seed);
                    let keys = ps::keypair();
                    let sig = keys.as_ref().ok().map(|(_, sk)| ps::sign(&v.msg, sk));
                    nc_common::set_randombytes_hook(None);
                    let (pk, sk) = keys.expect("keypair");
                    assert_eq!(pk, v.pk, "{} count {}: public key differs", $file, v.count);
                    assert_eq!(sk, v.sk, "{} count {}: secret key differs", $file, v.count);
                    let sig = sig.unwrap().expect("sign");
                    assert_eq!(sig.len(), ps::BYTES);
                    assert_eq!(
                        &sig[..],
                        &v.sm[..ps::BYTES],
                        "{} count {}: signature differs",
                        $file,
                        v.count
                    );
                    assert!(ps::verify(&sig, &v.msg, &pk));
                }
            }

            /// Round trips with the system RNG (pattern of `roundtrip()` in tests/test_sqisign.c).
            #[test]
            fn roundtrip() {
                for i in 0..$rounds {
                    let mut msg: Vec<u8> = (0..64usize).map(|j| (i * 31 + j) as u8).collect();
                    let (pk, sk) = ps::keypair().expect("keypair");
                    assert_eq!(pk.len(), ps::PUBLICKEYBYTES);
                    assert_eq!(sk.len(), ps::SECRETKEYBYTES);
                    assert_eq!(&sk[..ps::PUBLICKEYBYTES], &pk[..]);
                    let mut sig = ps::sign(&msg, &sk).expect("sign");
                    assert_eq!(sig.len(), ps::BYTES);
                    assert!(ps::verify(&sig, &msg, &pk));
                    msg[5] ^= 1;
                    assert!(!ps::verify(&sig, &msg, &pk), "tampered message accepted");
                    msg[5] ^= 1;
                    sig[ps::BYTES / 2] ^= 0x10;
                    assert!(!ps::verify(&sig, &msg, &pk), "tampered signature accepted");
                    sig[ps::BYTES / 2] ^= 0x10;
                    assert!(
                        !ps::verify(&sig[..ps::BYTES - 1], &msg, &pk),
                        "short signature accepted"
                    );
                    // empty message
                    let sig = ps::sign(&[], &sk).expect("sign empty");
                    assert!(ps::verify(&sig, &[], &pk));
                    assert!(!ps::verify(&sig, &msg, &pk));
                    // a signature does not verify under another key
                    if i == 0 {
                        let (pk2, _) = ps::keypair().expect("keypair");
                        assert!(!ps::verify(&sig, &[], &pk2));
                    }
                    // wrong secret key lengths are errors
                    assert_eq!(
                        ps::sign(&msg, &sk[..ps::SECRETKEYBYTES - 1]).unwrap_err(),
                        nc_common::NcError::InvalidLength
                    );
                    assert_eq!(
                        ps::sign(&msg, &[]).unwrap_err(),
                        nc_common::NcError::InvalidLength
                    );
                    assert_eq!(
                        ps::sign(&msg, &pk).unwrap_err(),
                        nc_common::NcError::InvalidLength
                    );
                }
            }

            #[test]
            fn modified_inputs_are_rejected() {
                let kats = load_kats($file);
                let v = &kats[0];
                let (sig, msg) = v.sm.split_at(ps::BYTES);

                // signature: one flipped bit in the curve coefficient, the challenge and each hint byte
                // (flips inside the response matrix are compared bit for bit against the C verifier in the
                // unit tests of the verification layer)
                for (i, bit) in [
                    (0usize, 0u8),
                    (7, 3),
                    (ps::BYTES - 3, 6),
                    (ps::BYTES - 10, 1),
                    (ps::BYTES - 2, 0),
                    (ps::BYTES - 1, 2),
                ] {
                    let mut s = sig.to_vec();
                    s[i] ^= 1 << bit;
                    assert!(
                        !ps::verify(&s, msg, &v.pk),
                        "{}: modified signature byte {} accepted",
                        $file,
                        i
                    );
                }
                // message
                let mut m = msg.to_vec();
                m[0] ^= 1;
                assert!(!ps::verify(sig, &m, &v.pk));
                let last = m.len() - 1;
                m[0] ^= 1;
                m[last] ^= 0x80;
                assert!(!ps::verify(sig, &m, &v.pk));
                assert!(!ps::verify(sig, &msg[..msg.len() - 1], &v.pk));
                // public key
                for i in [0usize, ps::PUBLICKEYBYTES / 2, ps::PUBLICKEYBYTES - 1] {
                    let mut p = v.pk.clone();
                    p[i] ^= 0x02;
                    assert!(
                        !ps::verify(sig, msg, &p),
                        "{}: modified public key byte {} accepted",
                        $file,
                        i
                    );
                }
                // signature and key of different vectors
                assert!(!ps::verify(sig, msg, &kats[1].pk));
                // wrong lengths
                assert!(!ps::verify(&sig[..ps::BYTES - 1], msg, &v.pk));
                assert!(!ps::verify(&v.sm, msg, &v.pk));
                assert!(!ps::verify(&[], msg, &v.pk));
                assert!(!ps::verify(sig, msg, &v.pk[..ps::PUBLICKEYBYTES - 1]));
                assert!(!ps::verify(sig, msg, &v.sk));
                assert!(!ps::verify(sig, msg, &[]));
                // and the untouched vector still verifies
                assert!(ps::verify(sig, msg, &v.pk));
            }

            /// Verification parses attacker-controlled data: malformed signatures and public keys must be
            /// rejected, never panic and never loop (mirrors `negative()` of tests/test_sqisign.c).
            #[test]
            fn malformed_signatures_and_keys_are_rejected() {
                const FP: usize = $fp; // FP_ENCODED_BYTES
                const RESP: usize = $resp; // RESPONSE_BYTES
                let kats = load_kats($file);
                let v = &kats[2];
                let (sig, msg) = v.sm.split_at(ps::BYTES);
                assert!(ps::verify(sig, msg, &v.pk));

                // One flipped bit in every $step-th byte of the signature. The only flips the specification's
                // verification can accept are in the top two bits of a response-matrix entry (they add a
                // point of order <= 4 that the isogeny kernel does not see); both sit in the last byte of an
                // entry, where bit 2 is flipped instead.
                let (mat0, mat1) = (2 * FP, 2 * FP + 4 * RESP);
                for i in (0..ps::BYTES).step_by($step) {
                    let mut bit = (i % 8) as u8;
                    if i >= mat0 && i < mat1 && (i - mat0) % RESP == RESP - 1 {
                        bit = 2;
                    }
                    let mut s = sig.to_vec();
                    s[i] ^= 1 << bit;
                    assert!(
                        !ps::verify(&s, msg, &v.pk),
                        "{}: signature byte {} bit {} flip accepted",
                        $file,
                        i,
                        bit
                    );
                }
                // one flipped bit in every $step-th byte of the public key, and in the hint
                for i in (0..ps::PUBLICKEYBYTES)
                    .step_by($step)
                    .chain([ps::PUBLICKEYBYTES - 1])
                {
                    let mut p = v.pk.clone();
                    p[i] ^= 1 << (i % 8);
                    assert!(
                        !ps::verify(sig, msg, &p),
                        "{}: public key byte {} flip accepted",
                        $file,
                        i
                    );
                }
                // every 7th value of the three hint bytes: only the original value verifies
                for h in 0..3 {
                    for val in (0..=255u8).step_by(7) {
                        let mut s = sig.to_vec();
                        let mut p = v.pk.clone();
                        let orig = match h {
                            0 => std::mem::replace(&mut s[ps::BYTES - 2], val),
                            1 => std::mem::replace(&mut s[ps::BYTES - 1], val),
                            _ => std::mem::replace(&mut p[ps::PUBLICKEYBYTES - 1], val),
                        };
                        assert_eq!(
                            ps::verify(&s, msg, &p),
                            val == orig,
                            "{}: hint {} value {}",
                            $file,
                            h,
                            val
                        );
                    }
                }
                // constant fillings
                for fill in [0x00u8, 0xff, 0x01, 0x80] {
                    let s = vec![fill; ps::BYTES];
                    let p = vec![fill; ps::PUBLICKEYBYTES];
                    assert!(!ps::verify(&s, msg, &v.pk));
                    assert!(!ps::verify(sig, msg, &p));
                    assert!(!ps::verify(&s, msg, &p));
                }
                // a field coordinate >= p (0xff..ff) in pk.A.re, pk.A.im, sig.A.re, sig.A.im: non-canonical
                for part in 0..4 {
                    let mut s = sig.to_vec();
                    let mut p = v.pk.clone();
                    let dst = if part < 2 { &mut p } else { &mut s };
                    dst[(part & 1) * FP..(part & 1) * FP + FP].fill(0xff);
                    assert!(
                        !ps::verify(&s, msg, &p),
                        "{}: non-canonical coordinate {} accepted",
                        $file,
                        part
                    );
                }
                // curve coefficients A = 0 and A = 2 (singular) in the public key and in the signature
                for case in 0..4 {
                    let mut s = sig.to_vec();
                    let mut p = v.pk.clone();
                    let dst = if case < 2 { &mut p } else { &mut s };
                    dst[..2 * FP].fill(0);
                    dst[0] = if case % 2 == 1 { 2 } else { 0 };
                    assert!(
                        !ps::verify(&s, msg, &p),
                        "{}: special coefficient case {} accepted",
                        $file,
                        case
                    );
                }
            }

            /// Signing with a malformed or inconsistent secret key returns an error: no panic, no endless
            /// loop, no signature that does not verify.
            #[test]
            fn malformed_secret_keys_are_rejected() {
                const FP: usize = $fp;
                let kats = load_kats($file);
                let v = &kats[1];
                let msg = b"malformed secret key test";
                for fill in [0x00u8, 0xff, 0x55] {
                    assert!(
                        ps::sign(msg, &vec![fill; ps::SECRETKEYBYTES]).is_err(),
                        "{}: sk filled {:02x}",
                        $file,
                        fill
                    );
                }
                // One corrupted byte in each field: pk.A, pk hint, norm, x, y, and the low byte of each matrix
                // entry (the matrix acts on (1, challenge) modulo 2^CHALLENGE_BITS, so a flipped top bit can be
                // invisible and signing then legitimately succeeds). Corruptions the structural validation
                // cannot see are caught because the signature is verified before it is returned.
                let o_n = ps::PUBLICKEYBYTES;
                let (o_x, o_y, o_m) = (o_n + FP, o_n + 2 * FP, o_n + 3 * FP);
                let mb = (ps::SECRETKEYBYTES - o_m) / 4;
                let offs = [
                    3,
                    FP + 3,
                    ps::PUBLICKEYBYTES - 1,
                    o_n,
                    o_n + 7,
                    o_x + 1,
                    o_x + 9,
                    o_y,
                    o_y + 11,
                    o_m,
                    o_m + mb,
                    o_m + 2 * mb + 1,
                    o_m + 3 * mb,
                ];
                for (k, &off) in offs.iter().enumerate() {
                    let mut sk = v.sk.clone();
                    sk[off] ^= 1 << (k % 8);
                    let r = ps::sign(msg, &sk);
                    assert!(
                        r.is_err(),
                        "{}: signing with secret key byte {} corrupted succeeded",
                        $file,
                        off
                    );
                }
                // structurally invalid keys are reported as invalid input
                assert_eq!(
                    ps::sign(msg, &vec![0u8; ps::SECRETKEYBYTES]).unwrap_err(),
                    nc_common::NcError::InvalidInput
                );
                // the untouched key still signs
                let sig = ps::sign(msg, &v.sk).expect("sign");
                assert!(ps::verify(&sig, msg, &v.pk));
            }

            /// A failing randomness source fails key generation and signing with `NcError::Rng`.
            #[test]
            fn rng_failure_is_reported() {
                let kats = load_kats($file);
                nc_common::set_randombytes_try_hook(Some(Box::new(|_buf: &mut [u8]| {
                    Err(nc_common::NcError::Rng)
                })));
                let k = ps::keypair();
                let s = ps::sign(b"x", &kats[0].sk);
                nc_common::set_randombytes_try_hook(None);
                assert_eq!(k.unwrap_err(), nc_common::NcError::Rng);
                assert_eq!(s.unwrap_err(), nc_common::NcError::Rng);
            }

            /// The PRNG state is per thread: concurrent signers do not disturb each other, and the whole
            /// operation fits a 1 MiB stack (the default of the main thread on Windows) with a wide margin:
            /// every worker runs on a 512 KiB stack.
            #[test]
            fn threads_and_stack() {
                let kats = std::sync::Arc::new(load_kats($file));
                let mut handles = Vec::new();
                for t in 0..3usize {
                    let kats = kats.clone();
                    let h = std::thread::Builder::new()
                        .stack_size(512 * 1024)
                        .spawn(move || {
                            // deterministic thread: reproduces KAT vector t
                            let v = &kats[t];
                            let seed: [u8; 48] =
                                v.seed.as_slice().try_into().expect("48-byte seed");
                            nc_common::set_randombytes_nist_drbg(&seed);
                            let (pk, sk) = ps::keypair().expect("keypair");
                            let sig = ps::sign(&v.msg, &sk).expect("sign");
                            nc_common::set_randombytes_hook(None);
                            assert_eq!(pk, v.pk);
                            assert_eq!(sk, v.sk);
                            assert_eq!(&sig[..], &v.sm[..ps::BYTES]);
                            assert!(ps::verify(&sig, &v.msg, &pk));
                            // and with the system RNG
                            let (pk, sk) = ps::keypair().expect("keypair");
                            let sig = ps::sign(b"thread", &sk).expect("sign");
                            assert!(ps::verify(&sig, b"thread", &pk));
                        })
                        .expect("spawn");
                    handles.push(h);
                }
                for h in handles {
                    h.join().expect("worker thread panicked");
                }
            }
        }
    };
}

// name, module, file, pk, sk, sig, round trips, FP_ENCODED_BYTES, RESPONSE_BYTES, default sign KATs, byte step
verify_tests!(
    lvl1,
    lvl1,
    "PQCsignKAT_270_SQIsign_p324_3.rsp",
    83,
    270,
    200,
    3,
    41,
    25,
    100,
    1
);
verify_tests!(
    lvl3,
    lvl3,
    "PQCsignKAT_417_SQIsign_p500_27.rsp",
    129,
    417,
    306,
    1,
    64,
    38,
    50,
    2
);
verify_tests!(
    lvl5,
    lvl5,
    "PQCsignKAT_549_SQIsign_p664_17.rsp",
    169,
    549,
    406,
    1,
    84,
    51,
    30,
    3
);
