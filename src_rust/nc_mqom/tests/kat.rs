//! Known-answer and functional tests for `nc_mqom`.
//!
//! The KAT files are the trimmed NIST round-3 `PQCsignKAT_*.rsp` files of the C library
//! (`../../tests/kat/mqom/`, the first 10 official vectors of each of the 18 parameter sets;
//! all of them are run). As in `tests/test_mqom.c`, the NIST
//! AES-256 CTR_DRBG is seeded with `seed`, then key generation and signing are run and compared
//! with `pk`, `sk` and `sm = msg || sig`.

use nc_common::{hex, set_randombytes_hook, set_randombytes_nist_drbg, NcError};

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
        let Some((key, value)) = line.split_once(" = ") else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "count" => {
                if let Some(v) = cur.take() {
                    out.push(v);
                }
                cur = Some(Vector {
                    seed: vec![],
                    msg: vec![],
                    pk: vec![],
                    sk: vec![],
                    sm: vec![],
                });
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

/// Digest size (2 * lambda / 8) of a parameter set, told from its signature size.
fn digest_bytes(sig_bytes: usize) -> usize {
    if sig_bytes >= 10000 {
        64
    } else if sig_bytes >= 5000 {
        48
    } else {
        32
    }
}

/// Runs `f` with a fallible `randombytes` hook on this thread: the first `good` requests are
/// filled (deterministically, another stream for every request), every later one overwrites
/// the buffer with a marker and fails. The hook is removed afterwards, also if `f` panics.
/// Returns the result of `f` and the number of requests it made.
fn with_failing_rng<T>(good: usize, f: impl FnOnce() -> T) -> (T, usize) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    struct Unhook;
    impl Drop for Unhook {
        fn drop(&mut self) {
            nc_common::set_randombytes_try_hook(None);
        }
    }
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let _unhook = Unhook;
    nc_common::set_randombytes_try_hook(Some(Box::new(move |buf: &mut [u8]| {
        let n = seen.fetch_add(1, Ordering::Relaxed);
        if n >= good {
            buf.fill(0xA5);
            return Err(NcError::Rng);
        }
        let mut x = 0x9E37_79B9_7F4A_7C15u64.wrapping_mul(n as u64 + 1);
        for b in buf.iter_mut() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = (x >> 24) as u8;
        }
        Ok(())
    })));
    let r = f();
    (r, calls.load(Ordering::Relaxed))
}

/// RNG-failure check of one randomized operation. With a working RNG `op` succeeds and makes
/// `expect_calls` requests; when request 0, 1, ... fails, `op` returns `Err(NcError::Rng)` and
/// stops at the failing request. Returns the output of the successful run.
fn check_rng_failure<T>(what: &str, expect_calls: usize, op: impl Fn() -> Result<T, NcError>) -> T {
    let (ok, calls) = with_failing_rng(usize::MAX, &op);
    let ok = ok.unwrap_or_else(|e| panic!("{what}: failed with a working RNG: {e:?}"));
    assert_eq!(
        calls, expect_calls,
        "{what}: number of randombytes requests"
    );
    for k in 0..calls {
        let (r, n) = with_failing_rng(k, &op);
        assert_eq!(
            r.err(),
            Some(NcError::Rng),
            "{what}: request {k} failed, so the operation must fail"
        );
        assert_eq!(
            n,
            k + 1,
            "{what}: no request may follow the failed request {k}"
        );
    }
    ok
}

/// Runs a deterministic operation under a failing RNG: it must not ask for randomness.
fn check_no_rng<T>(what: &str, op: impl FnOnce() -> T) -> T {
    let (r, calls) = with_failing_rng(0, op);
    assert_eq!(
        calls, 0,
        "{what}: a deterministic function called randombytes"
    );
    r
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
                assert_eq!(vectors.len(), 10);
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
                    assert!(
                        verify(&v.sm[v.msg.len()..], &v.msg, &v.pk),
                        "KAT signature {k} must verify"
                    );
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
                // tampered signature: one bit in every field (sig_id, salt, nonce, start,
                // middle and end of the opening)
                let dg = digest_bytes(BYTES);
                let sl = dg / 2;
                for pos in [
                    0,
                    dg - 1,
                    dg,
                    dg + sl - 1,
                    dg + sl,
                    dg + sl + 3,
                    dg + sl + 4,
                    BYTES / 2,
                    BYTES - 1,
                ] {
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
                assert!(!verify(&sig[..BYTES / 2], &msg, &pk));
                assert!(!verify(&[], &msg, &pk));
                let mut long = sig.clone();
                long.push(0);
                assert!(!verify(&long, &msg, &pk));
                assert!(!verify(&sig, &msg, &pk[..PUBLICKEYBYTES - 1]));
                assert!(!verify(&sig, &msg, &[]));
                assert_eq!(
                    sign(&msg, &sk[..SECRETKEYBYTES - 1]),
                    Err(nc_common::NcError::InvalidLength)
                );
                assert_eq!(sign(&msg, &[]), Err(nc_common::NcError::InvalidLength));
            }

            /// Malformed signatures of the right length never verify and never panic: all
            /// zero, all ones, pseudo-random, and a valid header (sig_id | salt | nonce, so the
            /// grinding check passes) followed by a pseudo-random opening or tail.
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
                // these run the whole verification: 3 random openings, 3 random tails
                let header = digest_bytes(BYTES) * 3 / 2 + 4;
                for j in 0..6usize {
                    bad.copy_from_slice(&sig);
                    if j < 3 {
                        fill(&mut bad[header..]);
                    } else {
                        fill(&mut bad[BYTES - (j - 2) * 16..]);
                    }
                    assert!(!verify(&bad, msg, &pk));
                }
            }

            /// A failing random number generator makes keypair and sign fail (no panic, no
            /// output computed from an unfilled buffer).
            #[test]
            fn rng_failure() {
                let (_, sk) = keypair().unwrap();
                nc_common::set_randombytes_try_hook(Some(Box::new(|_buf: &mut [u8]| {
                    Err(nc_common::NcError::Rng)
                })));
                let k = keypair();
                let s = sign(b"m", &sk);
                set_randombytes_hook(None);
                assert_eq!(k, Err(nc_common::NcError::Rng));
                assert_eq!(s, Err(nc_common::NcError::Rng));
            }

            /// `keypair` asks for seed_x and then for the public mseed_eq, `sign` for mseed
            /// and then for the salt: whichever of the two requests fails, the result is
            /// `Err(NcError::Rng)` and nothing follows the failed request. `verify` and the
            /// length check of `sign` never ask for randomness.
            #[test]
            fn rng_failure_each_request() {
                let (pk, sk) = check_rng_failure("keypair", 2, keypair);
                assert_eq!((pk.len(), sk.len()), (PUBLICKEYBYTES, SECRETKEYBYTES));
                let sig = check_rng_failure("sign", 2, || sign(b"rng failure", &sk));
                assert!(check_no_rng("verify", || verify(&sig, b"rng failure", &pk)));
                let (r, calls) = with_failing_rng(0, || sign(b"rng failure", &sk[1..]));
                assert_eq!((r, calls), (Err(NcError::InvalidLength), 0));
                // the hook is gone: the system RNG works again on this thread
                assert_ne!(keypair().unwrap(), keypair().unwrap());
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

tests!(
    cat1_gf16_fast_ct,
    "PQCsignKAT_cat1_gf16_fast_ct.rsp",
    64,
    96,
    3316
);
tests!(
    cat1_gf16_fast_ot,
    "PQCsignKAT_cat1_gf16_fast_ot.rsp",
    64,
    96,
    3316
);
tests!(
    cat1_gf16_short_ct,
    "PQCsignKAT_cat1_gf16_short_ct.rsp",
    64,
    96,
    2932
);
tests!(
    cat1_gf16_short_ot,
    "PQCsignKAT_cat1_gf16_short_ot.rsp",
    64,
    96,
    2932
);
tests!(
    cat1_gf2_shorter_ct,
    "PQCsignKAT_cat1_gf2_shorter_ct.rsp",
    52,
    72,
    2492
);
tests!(
    cat1_gf2_shorter_ot,
    "PQCsignKAT_cat1_gf2_shorter_ot.rsp",
    52,
    72,
    2492
);
tests!(
    cat3_gf16_fast_ct,
    "PQCsignKAT_cat3_gf16_fast_ct.rsp",
    96,
    144,
    7564
);
tests!(
    cat3_gf16_fast_ot,
    "PQCsignKAT_cat3_gf16_fast_ot.rsp",
    96,
    144,
    7660
);
tests!(
    cat3_gf16_short_ct,
    "PQCsignKAT_cat3_gf16_short_ct.rsp",
    96,
    144,
    6556
);
tests!(
    cat3_gf16_short_ot,
    "PQCsignKAT_cat3_gf16_short_ot.rsp",
    96,
    144,
    6556
);
tests!(
    cat3_gf2_shorter_ct,
    "PQCsignKAT_cat3_gf2_shorter_ct.rsp",
    78,
    108,
    5932
);
tests!(
    cat3_gf2_shorter_ot,
    "PQCsignKAT_cat3_gf2_shorter_ot.rsp",
    78,
    108,
    5890
);
tests!(
    cat5_gf16_fast_ct,
    "PQCsignKAT_cat5_gf16_fast_ct.rsp",
    128,
    192,
    13540
);
tests!(
    cat5_gf16_fast_ot,
    "PQCsignKAT_cat5_gf16_fast_ot.rsp",
    128,
    192,
    13380
);
tests!(
    cat5_gf16_short_ct,
    "PQCsignKAT_cat5_gf16_short_ct.rsp",
    128,
    192,
    12100
);
tests!(
    cat5_gf16_short_ot,
    "PQCsignKAT_cat5_gf16_short_ot.rsp",
    128,
    192,
    11716
);
tests!(
    cat5_gf2_shorter_ct,
    "PQCsignKAT_cat5_gf2_shorter_ct.rsp",
    104,
    144,
    10836
);
tests!(
    cat5_gf2_shorter_ot,
    "PQCsignKAT_cat5_gf2_shorter_ot.rsp",
    104,
    144,
    10804
);
