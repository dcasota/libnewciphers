//! Known-answer and behaviour tests for `nc_sdith`.
//!
//! The KAT files are the trimmed NIST `PQCsignKAT_*.rsp` files of the C library
//! (`tests/kat/sdith/`, the first 10 official records for category 1 and the first 5 for
//! categories 3 and 5). As in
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
            let get = |k: &str| {
                cur.get(k)
                    .unwrap_or_else(|| panic!("KAT record without {k}"))
                    .clone()
            };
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
        let (k, v) = line
            .split_once(" = ")
            .unwrap_or_else(|| panic!("bad KAT line: {line}"));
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
                let text = include_str!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../tests/kat/sdith/",
                    $file
                ));
                let recs = parse_kat(text);
                assert_eq!(
                    recs.len(),
                    $expected_vectors,
                    "number of KAT records in {}",
                    $file
                );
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
                    assert_eq!(
                        hex::encode(&sig),
                        hex::encode(&r.sm[r.msg.len()..]),
                        "signature, vector {n}"
                    );
                    assert!(
                        verify(&r.sm[r.msg.len()..], &r.msg, &r.pk),
                        "KAT signature verifies, vector {n}"
                    );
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
                for pos in [
                    0usize,
                    20,
                    BYTES / 3,
                    BYTES / 2,
                    BYTES - 40,
                    BYTES - 5,
                    BYTES - 1,
                ] {
                    let mut s2 = sig.clone();
                    s2[pos] ^= 0x04;
                    assert!(
                        !verify(&s2, msg, &pk),
                        "tampered signature byte {pos} accepted"
                    );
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
                assert_eq!(
                    sign(msg, &sk[..SECRETKEYBYTES - 1]).unwrap_err(),
                    NcError::InvalidLength
                );
                assert!(!verify(&sig[..BYTES / 2], msg, &pk));
                assert!(!verify(&[], msg, &pk));
                assert!(!verify(&sig, msg, &[]));
                assert_eq!(sign(msg, &[]).unwrap_err(), NcError::InvalidLength);
                // another key pair does not verify
                let (pk3, _) = keypair().unwrap();
                assert!(!verify(&sig, msg, &pk3));
            }

            /// Malformed signatures of the right length never verify and never panic: all
            /// zero, all ones, pseudo-random, and signatures whose trailer (hash_piop and the
            /// proof-of-work counter) is valid, so that the GGM opening and the VOLE
            /// reconstruction run on a random body.
            #[test]
            fn garbage_signatures() {
                let (pk, sk) = keypair().unwrap();
                let msg = b"garbage";
                let sig = sign(msg, &sk).unwrap();
                assert!(!verify(&vec![0u8; BYTES], msg, &pk));
                assert!(!verify(&vec![0xffu8; BYTES], msg, &pk));
                let mut state = 0x9E37_79B9u32;
                let mut fill = |buf: &mut [u8]| {
                    for b in buf.iter_mut() {
                        state ^= state << 13;
                        state ^= state >> 17;
                        state ^= state << 5;
                        *b = (state >> 11) as u8;
                    }
                };
                let mut bad = vec![0u8; BYTES];
                for _ in 0..10 {
                    fill(&mut bad);
                    assert!(!verify(&bad, msg, &pk));
                }
                // lambda / 8 from the public key size: 70 -> 16, 98 -> 24, 132 -> 32
                let lb = match PUBLICKEYBYTES {
                    70 => 16,
                    98 => 24,
                    _ => 32,
                };
                let trailer = 2 * lb + 4;
                for j in 0..12usize {
                    bad.copy_from_slice(&sig);
                    if j < 6 {
                        fill(&mut bad[..(BYTES - trailer) >> (j & 3)]);
                    } else {
                        fill(&mut bad[BYTES - (j - 5) * 24..]);
                    }
                    assert!(!verify(&bad, msg, &pk));
                }
            }

            /// A failing random number generator makes keypair and sign fail.
            #[test]
            fn rng_failure() {
                let (_, sk) = keypair().unwrap();
                nc_common::set_randombytes_try_hook(Some(Box::new(|_buf: &mut [u8]| {
                    Err(NcError::Rng)
                })));
                let k = keypair();
                let s = sign(b"m", &sk);
                set_randombytes_hook(None);
                assert_eq!(k.unwrap_err(), NcError::Rng);
                assert_eq!(s.unwrap_err(), NcError::Rng);
            }

            /// The public functions run on a thread with a 1 MB stack (the default of a
            /// Windows thread): large buffers live on the heap.
            #[test]
            fn small_stack() {
                let handle = std::thread::Builder::new()
                    .stack_size(1 << 20)
                    .spawn(|| {
                        let (pk, sk) = keypair().unwrap();
                        let sig = sign(b"small stack", &sk).unwrap();
                        assert!(verify(&sig, b"small stack", &pk));
                    })
                    .unwrap();
                handle.join().unwrap();
            }
        }
    };
}

sdith_tests!(cat1_fast, "sdith_cat1_fast.rsp", 10);
sdith_tests!(cat1_short, "sdith_cat1_short.rsp", 10);
sdith_tests!(cat1_fast_cipherpow, "sdith_cat1_fast_cipherpow.rsp", 10);
sdith_tests!(cat1_short_cipherpow, "sdith_cat1_short_cipherpow.rsp", 10);
sdith_tests!(cat3_fast, "sdith_cat3_fast.rsp", 5);
sdith_tests!(cat3_short, "sdith_cat3_short.rsp", 5);
sdith_tests!(cat3_fast_cipherpow, "sdith_cat3_fast_cipherpow.rsp", 5);
sdith_tests!(cat3_short_cipherpow, "sdith_cat3_short_cipherpow.rsp", 5);
sdith_tests!(cat5_fast, "sdith_cat5_fast.rsp", 5);
sdith_tests!(cat5_short, "sdith_cat5_short.rsp", 5);
sdith_tests!(cat5_fast_cipherpow, "sdith_cat5_fast_cipherpow.rsp", 5);
sdith_tests!(cat5_short_cipherpow, "sdith_cat5_short_cipherpow.rsp", 5);
