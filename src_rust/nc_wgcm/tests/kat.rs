//! wGCM (PROVISIONAL) tests, mirroring `tests/test_wgcm.c`. No NIST wGCM vectors exist.
//! 1. AEAD vectors for every profile from the independent Python model
//!    (`tests/kat/wgcm/wgcm_model_vectors.txt`), including deterministic IVs;
//! 2. third-party published hash vectors: Nath & Sarkar Poly-256 (= DGGP hash) and Polyval-256
//!    (= AVANZI hash) (`tests/kat/wgcm/nath_sarkar_hash_vectors.txt`);
//! 3. round trip for many lengths / tag sizes / profiles, in place;
//! 4. tamper: ciphertext, AAD, tag, nonce, profile -> decrypt fails and zeroes the output;
//! 5. parameter checks; IV generators (deterministic layout, random, invocation limit).

use nc_common::{hex, NcError};
use nc_wgcm::*;

fn kat(name: &str) -> String {
    let path = format!(
        "{}/../../tests/kat/wgcm/{}",
        env!("CARGO_MANIFEST_DIR"),
        name
    );
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot open {path}: {e}"))
}

fn field(s: &str) -> Vec<u8> {
    if s == "-" {
        Vec::new()
    } else {
        hex::decode(s)
    }
}

fn profile_of(s: &str) -> Profile {
    match s {
        "WGHASH" => Profile::Wghash,
        "DGGP" => Profile::Dggp,
        "AVANZI" => Profile::Avanzi,
        _ => panic!("unknown profile {s}"),
    }
}

const PROFILES: [Profile; 3] = [Profile::Wghash, Profile::Dggp, Profile::Avanzi];

#[test]
fn model_vectors() {
    let text = kat("wgcm_model_vectors.txt");
    let mut per = [0usize; 3];
    let mut lines = 0;
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        lines += 1;
        let f: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(f.len(), 7, "malformed vector line");
        let prof = profile_of(f[0]);
        let (key, iv, aad, pt, ct, tag) = (
            field(f[1]),
            field(f[2]),
            field(f[3]),
            field(f[4]),
            field(f[5]),
            field(f[6]),
        );
        assert!(key.len() == 32 && iv.len() == 24 && ct.len() == pt.len());
        let mut out = vec![0u8; pt.len()];
        let mut otag = vec![0u8; tag.len()];
        wgcm_encrypt_profile(prof, &key, &iv, &aad, &pt, &mut out, &mut otag).unwrap();
        assert_eq!(out, ct, "ciphertext, line {lines}");
        assert_eq!(otag, tag, "tag, line {lines}");
        wgcm_decrypt_profile(prof, &key, &iv, &aad, &ct, &mut out, &tag).unwrap();
        assert_eq!(out, pt, "plaintext, line {lines}");
        if prof == Profile::DEFAULT {
            // default entry points = WGHASH profile
            wgcm_encrypt(&key, &iv, &aad, &pt, &mut out, &mut otag).unwrap();
            assert_eq!((&out, &otag), (&ct, &tag));
            wgcm_decrypt(&key, &iv, &aad, &ct, &mut out, &tag).unwrap();
            assert_eq!(out, pt);
        }
        per[prof.id() as usize] += 1;
    }
    println!(
        "wgcm: {lines} model AEAD vectors (WGHASH {}, DGGP {}, AVANZI {})",
        per[0], per[1], per[2]
    );
    assert!(per.iter().all(|&n| n >= 15), "{per:?}");
    assert_eq!(per.iter().sum::<usize>(), lines);
}

#[test]
fn nath_sarkar_hash_vectors() {
    let text = kat("nath_sarkar_hash_vectors.txt");
    let mut n = 0;
    let mut per = [0usize; 3];
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        // "profile h blocks expected # comment"
        let f: Vec<&str> = line.split_whitespace().collect();
        assert!(f.len() >= 4, "malformed hash vector line");
        let prof = profile_of(f[0]);
        let h: [u8; 32] = field(f[1]).try_into().expect("32-byte key");
        let blocks = field(f[2]);
        let exp = field(f[3]);
        assert!(exp.len() == 32 && blocks.len() % 32 == 0);
        assert_eq!(
            wgcm_hash(prof, &h, &blocks).unwrap().to_vec(),
            exp,
            "hash vector {n}"
        );
        per[prof.id() as usize] += 1;
        n += 1;
    }
    println!(
        "wgcm: {n} Nath-Sarkar vectors (WGHASH {}, DGGP {}, AVANZI {})",
        per[0], per[1], per[2]
    );
    assert!(n >= 30);
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u8 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 24) as u8
    }
    fn buf(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next()).collect()
    }
}

fn is_zero(b: &[u8]) -> bool {
    b.iter().all(|&x| x == 0)
}

fn run_props(prof: Profile) {
    let mut rng = Rng(0x243f6a8885a308d3);
    let lens = [
        0usize, 1, 16, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 1000, 1100,
    ];
    let other = PROFILES[(prof.id() as usize + 1) % 3];
    let fail = Err(NcError::VerificationFailed);
    for (li, &len) in lens.iter().enumerate() {
        for (ti, &tl) in [16usize, 24, 32].iter().enumerate() {
            let al = (li * 7 + ti) % 100;
            let key = rng.buf(32);
            let mut iv = rng.buf(24);
            let mut aad = rng.buf(al);
            let pt = rng.buf(len);
            let mut ct = vec![0u8; len];
            let mut tag = vec![0u8; tl];
            let mut out = vec![0u8; len];
            wgcm_encrypt_profile(prof, &key, &iv, &aad, &pt, &mut ct, &mut tag).unwrap();
            wgcm_decrypt_profile(prof, &key, &iv, &aad, &ct, &mut out, &tag).unwrap();
            assert_eq!(out, pt);
            // in place both ways
            let mut tag2 = vec![0u8; tl];
            wgcm_encrypt_profile_in_place(prof, &key, &iv, &aad, &mut out, &mut tag2).unwrap();
            assert_eq!((&out, &tag2), (&ct, &tag));
            wgcm_decrypt_profile_in_place(prof, &key, &iv, &aad, &mut out, &tag).unwrap();
            assert_eq!(out, pt);
            // a shorter tag is a prefix of the longer one
            if tl > 16 {
                let mut short = vec![0u8; 16];
                wgcm_encrypt_profile(prof, &key, &iv, &aad, &pt, &mut out, &mut short).unwrap();
                assert_eq!(short, &tag[..16]);
            }
            if len > 0 {
                ct[len / 2] ^= 0x10;
                out.fill(0xAA);
                assert_eq!(
                    wgcm_decrypt_profile(prof, &key, &iv, &aad, &ct, &mut out, &tag),
                    fail
                );
                assert!(is_zero(&out), "output must be zeroed");
                ct[len / 2] ^= 0x10;
            }
            if al > 0 {
                aad[0] ^= 1;
                out.fill(0xAA);
                assert_eq!(
                    wgcm_decrypt_profile(prof, &key, &iv, &aad, &ct, &mut out, &tag),
                    fail
                );
                assert!(is_zero(&out));
                aad[0] ^= 1;
            }
            // tag bits in the last, first and a middle byte
            for (pos, bit) in [(tl - 1, 0x80u8), (0, 0x01), (tl / 2, 0x10)] {
                tag[pos] ^= bit;
                out.fill(0xAA);
                assert_eq!(
                    wgcm_decrypt_profile(prof, &key, &iv, &aad, &ct, &mut out, &tag),
                    fail
                );
                assert!(is_zero(&out));
                tag[pos] ^= bit;
            }
            iv[23] ^= 1;
            out.fill(0xAA);
            assert_eq!(
                wgcm_decrypt_profile(prof, &key, &iv, &aad, &ct, &mut out, &tag),
                fail
            );
            assert!(is_zero(&out));
            iv[23] ^= 1;
            // a different profile must reject (hash differs) - except for empty A and C, where
            // every profile hashes the all-zero length block to S = 0, so the tags coincide
            out.fill(0xAA);
            let r = wgcm_decrypt_profile(other, &key, &iv, &aad, &ct, &mut out, &tag);
            if len > 0 || al > 0 {
                assert_eq!(r, fail);
                assert!(is_zero(&out));
            } else {
                assert_eq!(r, Ok(()));
            }
        }
    }
    let (key, iv, pt) = ([1u8; 32], [2u8; 24], [3u8; 32]);
    let (mut ct, mut out, mut tag) = ([0u8; 32], [0xAAu8; 32], [0u8; 32]);
    let e = Err(NcError::InvalidLength);
    assert_eq!(
        wgcm_encrypt_profile(prof, &key[..16], &iv, &[], &pt, &mut ct, &mut tag[..16]),
        e,
        "keylen 16 must fail"
    );
    assert_eq!(
        wgcm_encrypt_profile(prof, &key, &iv[..12], &[], &pt, &mut ct, &mut tag[..16]),
        e,
        "noncelen 12 must fail"
    );
    assert_eq!(
        wgcm_encrypt_profile(prof, &key, &iv, &[], &pt, &mut ct, &mut tag[..12]),
        e,
        "taglen 12 must fail"
    );
    assert_eq!(
        wgcm_encrypt_profile(prof, &key, &iv, &[], &pt, &mut ct[..31], &mut tag[..16]),
        e,
        "length mismatch must fail"
    );
    assert_eq!(
        wgcm_encrypt_profile_in_place(prof, &key[..24], &iv, &[], &mut ct, &mut tag[..16]),
        e
    );
    assert_eq!(
        wgcm_decrypt_profile(prof, &key, &iv, &[], &ct, &mut out, &tag[..20]),
        e,
        "taglen 20 must fail"
    );
    assert!(is_zero(&out), "invalid parameters zero the output");
    out.fill(0xAA);
    assert_eq!(
        wgcm_decrypt_profile(prof, &key[..31], &iv, &[], &ct, &mut out, &tag[..16]),
        e
    );
    assert!(is_zero(&out));
}

#[test]
fn props_wghash() {
    run_props(Profile::Wghash);
}

#[test]
fn props_dggp() {
    run_props(Profile::Dggp);
}

#[test]
fn props_avanzi() {
    run_props(Profile::Avanzi);
}

#[test]
fn profiles_and_iv_generators() {
    assert_eq!(
        Profile::from_id(3),
        Err(NcError::InvalidInput),
        "profile 3 must fail"
    );
    assert_eq!(
        Profile::from_id(-1),
        Err(NcError::InvalidInput),
        "profile -1 must fail"
    );
    assert_eq!(Profile::from_id(7), Err(NcError::InvalidInput));
    for p in PROFILES {
        assert_eq!(Profile::from_id(p.id()), Ok(p));
    }
    assert_eq!(Profile::default(), Profile::Wghash);
    assert_eq!(PROFILE_DEFAULT, PROFILE_WGHASH);
    assert_eq!(
        wgcm_hash(Profile::Dggp, &[0; 32], &[0; 33]),
        Err(NcError::InvalidLength)
    );

    // deterministic IV: fixed || 96-bit big-endian invocation counter from 0
    let fixed = [
        0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab,
    ];
    let mut g = wgcm_ivgen_init_deterministic(&fixed);
    for i in 0..3u8 {
        let iv = wgcm_ivgen_next(&mut g).unwrap();
        assert!(
            iv[..12] == fixed && is_zero(&iv[12..23]) && iv[23] == i,
            "deterministic IV layout {i}"
        );
    }
    // invocation limit: 2^64 - 1 IVs per generator (key)
    g.count = MAX_INVOCATIONS - 1;
    let iv = g.next().unwrap();
    assert!(
        is_zero(&iv[12..16]) && iv[16] == 0xff && iv[22] == 0xff && iv[23] == 0xfe,
        "last invocation field"
    );
    assert_eq!(
        g.next(),
        Err(NcError::InvalidInput),
        "invocation limit must be enforced"
    );
    assert_eq!(g.next(), Err(NcError::InvalidInput));
    // random IV: 192 random bits
    let mut g = wgcm_ivgen_init_random();
    let (a, b) = (g.next().unwrap(), g.next().unwrap());
    assert_ne!(a, b, "random IVs");
    assert_eq!(g.count, 2);
    // ... taken from nc_common::randombytes (24 bytes per IV)
    nc_common::set_randombytes_hook(Some(Box::new(|buf: &mut [u8]| {
        assert_eq!(buf.len(), 24);
        buf.fill(0x5c);
    })));
    assert_eq!(g.next().unwrap(), [0x5c; 24]);
    nc_common::set_randombytes_hook(None);
    g.count = MAX_INVOCATIONS;
    assert_eq!(g.next(), Err(NcError::InvalidInput), "random ivgen limit");
}

/// Only 32-byte keys, 24-byte nonces and 16/24/32-byte tags exist; every tag byte is compared;
/// a rejected decryption leaves nothing but zeros (the tag is checked before decrypting).
#[test]
fn parameter_space_and_tag_bytes() {
    let e = Err(NcError::InvalidLength);
    let (k, n, pt) = ([9u8; 64], [7u8; 32], [0x33u8; 40]);
    let mut ct = [0u8; 40];
    let mut dt = [0u8; 40];
    let mut t = [0u8; 64];
    for tl in [0usize, 1, 4, 8, 12, 15, 17, 23, 25, 31, 33, 64] {
        assert_eq!(
            wgcm_encrypt(&k[..32], &n[..24], b"", &pt, &mut ct, &mut t[..tl]),
            e,
            "taglen {tl}"
        );
        dt = [0xAA; 40];
        assert_eq!(
            wgcm_decrypt(&k[..32], &n[..24], b"", &ct, &mut dt, &t[..tl]),
            e,
            "decrypt taglen {tl}"
        );
        assert!(is_zero(&dt));
    }
    for nl in [0usize, 8, 12, 16, 23, 25, 32] {
        assert_eq!(
            wgcm_encrypt(&k[..32], &n[..nl], b"", &pt, &mut ct, &mut t[..32]),
            e,
            "noncelen {nl}"
        );
        assert_eq!(
            wgcm_decrypt(&k[..32], &n[..nl], b"", &ct, &mut dt, &t[..32]),
            e,
            "noncelen {nl}"
        );
    }
    for kl in [0usize, 16, 24, 31, 33, 64] {
        assert_eq!(
            wgcm_encrypt(&k[..kl], &n[..24], b"", &pt, &mut ct, &mut t[..32]),
            e,
            "keylen {kl}"
        );
        assert_eq!(
            wgcm_decrypt(&k[..kl], &n[..24], b"", &ct, &mut dt, &t[..32]),
            e,
            "keylen {kl}"
        );
    }
    // empty message and empty AAD
    wgcm_encrypt(&k[..32], &n[..24], b"", b"", &mut [], &mut t[..16]).unwrap();
    wgcm_decrypt(&k[..32], &n[..24], b"", b"", &mut [], &t[..16]).unwrap();
    t[0] ^= 1;
    assert_eq!(
        wgcm_decrypt(&k[..32], &n[..24], b"", b"", &mut [], &t[..16]),
        Err(NcError::VerificationFailed)
    );
    for prof in PROFILES {
        for tl in [16usize, 24, 32] {
            let mut t32 = [0u8; 32];
            wgcm_encrypt_profile(
                prof,
                &k[..32],
                &n[..24],
                &pt[..7],
                &pt,
                &mut ct,
                &mut t[..tl],
            )
            .unwrap();
            wgcm_encrypt_profile(prof, &k[..32], &n[..24], &pt[..7], &pt, &mut dt, &mut t32)
                .unwrap();
            assert!(
                t[..tl] == t32[..tl] && ct == dt,
                "a shorter tag is a prefix of the 32-byte tag"
            );
            for j in 0..tl {
                t[j] ^= 0x04;
                dt = ct;
                assert_eq!(
                    wgcm_decrypt_profile_in_place(
                        prof,
                        &k[..32],
                        &n[..24],
                        &pt[..7],
                        &mut dt,
                        &t[..tl]
                    ),
                    Err(NcError::VerificationFailed),
                    "{prof:?} taglen {tl}: bad tag byte {j} accepted"
                );
                assert!(is_zero(&dt));
                t[j] ^= 0x04;
            }
            wgcm_decrypt_profile(prof, &k[..32], &n[..24], &pt[..7], &ct, &mut dt, &t[..tl])
                .unwrap();
            assert_eq!(dt, pt);
        }
    }
}

/// A failing random number generator makes the random IV generator return `Err(NcError::Rng)`:
/// no IV, no panic, and the invocation counter does not advance. The deterministic generator
/// and the AEAD itself never ask for randomness.
#[test]
fn ivgen_rng_failure() {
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
    {
        let _unhook = Unhook; // removes the hook also if an assertion below fails
        nc_common::set_randombytes_try_hook(Some(Box::new(move |buf: &mut [u8]| {
            seen.fetch_add(1, Ordering::Relaxed);
            buf.fill(0xA5);
            Err(NcError::Rng)
        })));
        let mut g = wgcm_ivgen_init_random();
        assert_eq!(g.next(), Err(NcError::Rng));
        assert_eq!(wgcm_ivgen_next(&mut g), Err(NcError::Rng));
        assert_eq!(
            (g.count, calls.load(Ordering::Relaxed)),
            (0, 2),
            "a failed request issues no IV"
        );
        // the invocation limit is checked before the RNG is asked
        g.count = MAX_INVOCATIONS;
        assert_eq!(g.next(), Err(NcError::InvalidInput));
        // deterministic generator and AEAD: no request
        let mut d = wgcm_ivgen_init_deterministic(&[0xb0; 12]);
        let iv = d.next().unwrap();
        let (mut ct, mut pt, mut tag) = ([0u8; 5], [0u8; 5], [0u8; 16]);
        wgcm_encrypt(&[1u8; 32], &iv, b"aad", b"hello", &mut ct, &mut tag).unwrap();
        wgcm_decrypt(&[1u8; 32], &iv, b"aad", &ct, &mut pt, &tag).unwrap();
        assert_eq!(
            (&pt, d.count, calls.load(Ordering::Relaxed)),
            (b"hello", 1, 2)
        );
    }
    // the hook is gone: the system RNG works again on this thread
    let mut g = wgcm_ivgen_init_random();
    assert_ne!(g.next().unwrap(), g.next().unwrap());
    assert_eq!((g.count, calls.load(Ordering::Relaxed)), (2, 2));
}
