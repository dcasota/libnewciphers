//! Known-answer and functional tests for `nc_mqom`.
//!
//! The KAT files are the trimmed NIST round-3 `PQCsignKAT_*.rsp` files of the C library
//! (`../../tests/kat/mqom/`, 3 vectors per parameter set). As in `tests/test_mqom.c`, the NIST
//! AES-256 CTR_DRBG is seeded with `seed`, then key generation and signing are run and compared
//! with `pk`, `sk` and `sm = msg || sig`.

use nc_common::{hex, set_randombytes_hook, set_randombytes_nist_drbg};

struct Vector {
    seed: Vec<u8>,
    msg: Vec<u8>,
    pk: Vec<u8>,
    sk: Vec<u8>,
    sm: Vec<u8>,
}

fn parse_rsp(text: &str) -> Vec<Vector> {
    let mut out = Vec::new();
    let mut cur: Option<Vector> = None;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(" = ") else { continue };
        let value = value.trim();
        match key.trim() {
            "count" => {
                if let Some(v) = cur.take() {
                    out.push(v);
                }
                cur = Some(Vector { seed: vec![], msg: vec![], pk: vec![], sk: vec![], sm: vec![] });
            }
            "seed" => cur.as_mut().unwrap().seed = hex::decode(value),
            "msg" => cur.as_mut().unwrap().msg = hex::decode(value),
            "pk" => cur.as_mut().unwrap().pk = hex::decode(value),
            "sk" => cur.as_mut().unwrap().sk = hex::decode(value),
            "sm" => cur.as_mut().unwrap().sm = hex::decode(value),
            "mlen" => assert!(value.parse::<usize>().is_ok()),
            "smlen" => assert!(value.parse::<usize>().is_ok()),
            _ => {}
        }
    }
    if let Some(v) = cur.take() {
        out.push(v);
    }
    out
}

macro_rules! tests {
    ($ps:ident, $file:literal, $pk:literal, $sk:literal, $sig:literal) => {
        mod $ps {
            use super::*;
            use nc_mqom::$ps::*;

            #[test]
            fn sizes() {
                assert_eq!(PUBLICKEYBYTES, $pk);
                assert_eq!(SECRETKEYBYTES, $sk);
                assert_eq!(BYTES, $sig);
            }

            #[test]
            fn kat() {
                let text = std::fs::read_to_string(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../tests/kat/mqom/",
                    $file
                ))
                .expect("KAT file");
                let vectors = parse_rsp(&text);
                assert_eq!(vectors.len(), 3);
                for (k, v) in vectors.iter().enumerate() {
                    let seed: [u8; 48] = v.seed.as_slice().try_into().expect("48-byte seed");
                    set_randombytes_nist_drbg(&seed);
                    let (pk, sk) = keypair().unwrap();
                    let sig = sign(&v.msg, &sk).unwrap();
                    set_randombytes_hook(None);
                    assert_eq!(pk, v.pk, "pk of vector {k}");
                    assert_eq!(sk, v.sk, "sk of vector {k}");
                    assert_eq!(v.sm.len(), v.msg.len() + BYTES, "smlen of vector {k}");
                    assert_eq!(&v.sm[..v.msg.len()], &v.msg[..], "sm prefix of vector {k}");
                    assert_eq!(sig, &v.sm[v.msg.len()..], "signature of vector {k}");
                    assert!(verify(&sig, &v.msg, &pk), "KAT signature {k} must verify");
                    assert!(verify(&v.sm[v.msg.len()..], &v.msg, &v.pk));
                }
            }

            #[test]
            fn roundtrip_and_tamper() {
                let (pk, sk) = keypair().unwrap();
                assert_eq!(pk.len(), PUBLICKEYBYTES);
                assert_eq!(sk.len(), SECRETKEYBYTES);
                let mut msg = b"libnewciphers MQOM round trip".to_vec();
                let mut sig = sign(&msg, &sk).unwrap();
                assert_eq!(sig.len(), BYTES);
                assert!(verify(&sig, &msg, &pk));
                // empty message
                let sig_empty = sign(&[], &sk).unwrap();
                assert!(verify(&sig_empty, &[], &pk));
                assert!(!verify(&sig_empty, &msg, &pk));
                // tampered message
                msg[0] ^= 1;
                assert!(!verify(&sig, &msg, &pk));
                msg[0] ^= 1;
                // tampered signature: digest, salt, nonce, middle and end of the opening
                for pos in [0, 33, 49, BYTES / 2, BYTES - 1] {
                    sig[pos] ^= 0x10;
                    assert!(!verify(&sig, &msg, &pk), "tampered byte {pos} accepted");
                    sig[pos] ^= 0x10;
                }
                assert!(verify(&sig, &msg, &pk));
                // wrong public key
                let (pk2, _) = keypair().unwrap();
                assert!(!verify(&sig, &msg, &pk2));
                // wrong lengths
                assert!(!verify(&sig[..BYTES - 1], &msg, &pk));
                let mut long = sig.clone();
                long.push(0);
                assert!(!verify(&long, &msg, &pk));
                assert!(!verify(&sig, &msg, &pk[..PUBLICKEYBYTES - 1]));
                assert_eq!(sign(&msg, &sk[..SECRETKEYBYTES - 1]), Err(nc_common::NcError::InvalidLength));
            }
        }
    };
}

tests!(cat1_gf16_fast_ct, "PQCsignKAT_cat1_gf16_fast_ct.rsp", 64, 96, 3316);
tests!(cat1_gf16_fast_ot, "PQCsignKAT_cat1_gf16_fast_ot.rsp", 64, 96, 3316);
tests!(cat1_gf16_short_ct, "PQCsignKAT_cat1_gf16_short_ct.rsp", 64, 96, 2932);
tests!(cat1_gf16_short_ot, "PQCsignKAT_cat1_gf16_short_ot.rsp", 64, 96, 2932);
tests!(cat1_gf2_shorter_ct, "PQCsignKAT_cat1_gf2_shorter_ct.rsp", 52, 72, 2492);
tests!(cat1_gf2_shorter_ot, "PQCsignKAT_cat1_gf2_shorter_ot.rsp", 52, 72, 2492);
