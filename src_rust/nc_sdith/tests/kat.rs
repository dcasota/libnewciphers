//! Known-answer and behaviour tests for `nc_sdith`.
//!
//! The KAT files are the trimmed NIST `PQCsignKAT_*.rsp` files of the C library
//! (`tests/kat/sdith/`, 3 records for category 1, 1 record for categories 3 and 5). As in
//! `tests/test_sdith.c`, the NIST AES-256 CTR_DRBG is seeded with the record's `seed`, then
//! `keypair` and `sign` are called (one `randombytes` call each) and pk, sk and the signature
//! are compared byte for byte; the KAT signature must also verify.

use nc_common::{hex, set_randombytes_hook, set_randombytes_nist_drbg, NcError};

struct Record {
    seed: [u8; 48],
    msg: Vec<u8>,
    pk: Vec<u8>,
    sk: Vec<u8>,
    sm: Vec<u8>,
}

fn parse_kat(text: &str) -> Vec<Record> {
    let mut recs = Vec::new();
    let mut cur: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut flush = |cur: &mut std::collections::HashMap<String, String>| {
        if cur.contains_key("count") {
            let get = |k: &str| cur.get(k).unwrap_or_else(|| panic!("KAT record without {k}")).clone();
            let mlen: usize = get("mlen").parse().unwrap();
            let smlen: usize = get("smlen").parse().unwrap();
            let msg = hex::decode(&get("msg"));
            let sm = hex::decode(&get("sm"));
            assert_eq!(msg.len(), mlen);
            assert_eq!(sm.len(), smlen);
            recs.push(Record {
                seed: hex::decode(&get("seed")).try_into().expect("48-byte seed"),
                msg,
                pk: hex::decode(&get("pk")),
                sk: hex::decode(&get("sk")),
                sm,
            });
        }
        cur.clear();
    };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = line.split_once(" = ").unwrap_or_else(|| panic!("bad KAT line: {line}"));
        if k == "count" {
            flush(&mut cur);
        }
        cur.insert(k.to_string(), v.to_string());
    }
    flush(&mut cur);
    recs
}

macro_rules! sdith_tests {
    ($name:ident, $file:expr, $expected_vectors:expr) => {
        mod $name {
            use super::*;
            use nc_sdith::$name::*;

            #[test]
            fn kat() {
                let text = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/kat/sdith/", $file));
                let recs = parse_kat(text);
                assert_eq!(recs.len(), $expected_vectors, "number of KAT records in {}", $file);
                for (n, r) in recs.iter().enumerate() {
                    assert_eq!(r.pk.len(), PUBLICKEYBYTES);
                    assert_eq!(r.sk.len(), SECRETKEYBYTES);
                    assert_eq!(r.sm.len(), r.msg.len() + BYTES);
                    set_randombytes_nist_drbg(&r.seed);
                    let (pk, sk) = keypair().unwrap();
                    let sig = sign(&r.msg, &sk).unwrap();
                    set_randombytes_hook(None);
                    assert_eq!(hex::encode(&pk), hex::encode(&r.pk), "pk, vector {n}");
                    assert_eq!(hex::encode(&sk), hex::encode(&r.sk), "sk, vector {n}");
                    assert_eq!(&r.sm[..r.msg.len()], &r.msg[..], "sm prefix, vector {n}");
                    assert_eq!(hex::encode(&sig), hex::encode(&r.sm[r.msg.len()..]), "signature, vector {n}");
                    assert!(verify(&r.sm[r.msg.len()..], &r.msg, &r.pk), "KAT signature verifies, vector {n}");
                }
            }

            #[test]
            fn roundtrip_and_rejection() {
                let (pk, sk) = keypair().unwrap();
                assert_eq!(pk.len(), PUBLICKEYBYTES);
                assert_eq!(sk.len(), SECRETKEYBYTES);
                let msg = b"libnewciphers SDitH round-trip test message";
                let sig = sign(msg, &sk).unwrap();
                assert_eq!(sig.len(), BYTES);
                assert!(verify(&sig, msg, &pk));
                // empty message
                let sig0 = sign(b"", &sk).unwrap();
                assert!(verify(&sig0, b"", &pk));
                assert!(!verify(&sig0, msg, &pk));
                // tampered message
                let mut m2 = msg.to_vec();
                m2[3] ^= 1;
                assert!(!verify(&sig, &m2, &pk));
                // tampered signature: one bit in several places (salt, middle, hash, counter)
                for pos in [0usize, 20, BYTES / 3, BYTES / 2, BYTES - 40, BYTES - 5, BYTES - 1] {
                    let mut s2 = sig.clone();
                    s2[pos] ^= 0x04;
                    assert!(!verify(&s2, msg, &pk), "tampered signature byte {pos} accepted");
                }
                // tampered public key
                let mut pk2 = pk.clone();
                pk2[PUBLICKEYBYTES - 1] ^= 1;
                assert!(!verify(&sig, msg, &pk2));
                // wrong lengths
                assert!(!verify(&sig[..BYTES - 1], msg, &pk));
                let mut long = sig.clone();
                long.push(0);
                assert!(!verify(&long, msg, &pk));
                assert!(!verify(&sig, msg, &pk[..PUBLICKEYBYTES - 1]));
                assert_eq!(sign(msg, &sk[..SECRETKEYBYTES - 1]).unwrap_err(), NcError::InvalidLength);
                // another key pair does not verify
                let (pk3, _) = keypair().unwrap();
                assert!(!verify(&sig, msg, &pk3));
            }
        }
    };
}

sdith_tests!(cat1_fast, "sdith_cat1_fast.rsp", 3);
sdith_tests!(cat1_short, "sdith_cat1_short.rsp", 3);
sdith_tests!(cat1_fast_cipherpow, "sdith_cat1_fast_cipherpow.rsp", 3);
sdith_tests!(cat1_short_cipherpow, "sdith_cat1_short_cipherpow.rsp", 3);
sdith_tests!(cat3_fast, "sdith_cat3_fast.rsp", 1);
sdith_tests!(cat3_short, "sdith_cat3_short.rsp", 1);
sdith_tests!(cat3_fast_cipherpow, "sdith_cat3_fast_cipherpow.rsp", 1);
sdith_tests!(cat3_short_cipherpow, "sdith_cat3_short_cipherpow.rsp", 1);
sdith_tests!(cat5_fast, "sdith_cat5_fast.rsp", 1);
sdith_tests!(cat5_short, "sdith_cat5_short.rsp", 1);
sdith_tests!(cat5_fast_cipherpow, "sdith_cat5_fast_cipherpow.rsp", 1);
sdith_tests!(cat5_short_cipherpow, "sdith_cat5_short_cipherpow.rsp", 1);
