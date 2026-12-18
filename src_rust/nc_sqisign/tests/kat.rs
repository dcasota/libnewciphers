//! Known-answer tests against the NIST-style `.rsp` files in `tests/kat/sqisign/` (the first vectors of
//! the upstream `PQCsignKAT_*.rsp` files; `sm` = signature || message).
//!
//! Through the public API this file checks: verification of every vector, bit-exact key generation and
//! signing (the NIST AES-256 CTR_DRBG is seeded with the `seed` of the vector, exactly like
//! `tests/test_sqisign.c`), rejection of modified inputs and wrong lengths, and round trips with the
//! system RNG (same pattern as the C test).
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
        let Some((key, val)) = line.trim().split_once(" = ") else { continue };
        let val = val.trim();
        if key == "count" {
            out.push(KatVector { count: val.parse().expect("count"), seed: vec![], msg: vec![], pk: vec![], sk: vec![], sm: vec![] });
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
    let path = format!("{}/../../tests/kat/sqisign/{}", env!("CARGO_MANIFEST_DIR"), file);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {path}: {e}"));
    let v = parse_rsp(&text);
    assert!(!v.is_empty(), "no vectors in {path}");
    v
}

macro_rules! verify_tests {
    ($name:ident, $m:ident, $file:literal, $pk:literal, $sk:literal, $sig:literal, $rounds:literal) => {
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
                    assert!(ps::verify(sig, msg, &v.pk), "{} count {}: KAT signature rejected", $file, v.count);
                }
            }

            /// Key generation and signing reproduce pk, sk and the signature of every vector bit for bit.
            #[test]
            fn kat_keygen_sign() {
                let kats = load_kats($file);
                for v in &kats {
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
                    assert_eq!(&sig[..], &v.sm[..ps::BYTES], "{} count {}: signature differs", $file, v.count);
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
                    assert!(!ps::verify(&sig[..ps::BYTES - 1], &msg, &pk), "short signature accepted");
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
                    assert_eq!(ps::sign(&msg, &sk[..ps::SECRETKEYBYTES - 1]).unwrap_err(), nc_common::NcError::InvalidLength);
                    assert_eq!(ps::sign(&msg, &[]).unwrap_err(), nc_common::NcError::InvalidLength);
                    assert_eq!(ps::sign(&msg, &pk).unwrap_err(), nc_common::NcError::InvalidLength);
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
                for (i, bit) in [(0usize, 0u8), (7, 3), (ps::BYTES - 3, 6), (ps::BYTES - 10, 1), (ps::BYTES - 2, 0), (ps::BYTES - 1, 2)] {
                    let mut s = sig.to_vec();
                    s[i] ^= 1 << bit;
                    assert!(!ps::verify(&s, msg, &v.pk), "{}: modified signature byte {} accepted", $file, i);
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
                    assert!(!ps::verify(sig, msg, &p), "{}: modified public key byte {} accepted", $file, i);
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
        }
    };
}

verify_tests!(lvl1, lvl1, "PQCsignKAT_270_SQIsign_p324_3.rsp", 83, 270, 200, 3);
verify_tests!(lvl3, lvl3, "PQCsignKAT_417_SQIsign_p500_27.rsp", 129, 417, 306, 1);
verify_tests!(lvl5, lvl5, "PQCsignKAT_549_SQIsign_p664_17.rsp", 169, 549, 406, 1);
