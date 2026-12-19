//! Tests of nc_ed25519 (counterpart of ../../tests/test_ed25519.c), on the vector files in
//! ../../tests/kat/ed25519/ (see README.md there):
//!   rfc8032.txt                          RFC 8032 Sec. 7.1, 7.2, 7.3 (all 10 vectors)
//!   wycheproof_ed25519_test.json         Project Wycheproof, all 210 cases
//!   wycheproof_acceptable_verdicts.txt   verdict (libsodium) for its 29 "acceptable" cases
//!   speccheck.txt                        the 12 cases of ed25519-speccheck
//!   edge_oracle.txt                      crafted edge inputs, verdicts from libsodium
//!   crosscheck_openssl.txt               key pairs and signatures made by OpenSSL
//! No expected value in these files was produced by libnewciphers. Every pure-Ed25519 vector
//! runs through the public API and through both field implementations (5 x 51-bit and
//! 10 x 25.5-bit limbs).

use nc_common::{hex, NcError};
use nc_ed25519::test_backends::*;
use nc_ed25519::*;
use std::collections::HashMap;

const KAT_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/kat/ed25519/");

fn read(name: &str) -> String {
    std::fs::read_to_string(format!("{KAT_DIR}{name}")).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// Hex field of a vector file; "-" is the empty string.
fn hx(s: &str) -> Vec<u8> {
    if s == "-" {
        Vec::new()
    } else {
        hex::decode(s)
    }
}

fn a32(v: &[u8]) -> [u8; 32] {
    v.try_into().expect("32 bytes")
}

/// Public key through the public function and both field implementations, which must agree.
fn pubkey(sk: &[u8]) -> Vec<u8> {
    let pk = public_from_private(sk).unwrap();
    assert_eq!(public_from_private_fe64(&a32(sk)).to_vec(), pk, "fe64 public key differs");
    assert_eq!(public_from_private_fe32(&a32(sk)).to_vec(), pk, "fe32 public key differs");
    pk
}

/// Ed25519 signature through the public function and both field implementations.
fn sig_all(msg: &[u8], sk: &[u8]) -> Vec<u8> {
    let s = sign(msg, sk).unwrap();
    assert_eq!(sign_fe64(msg, sk).unwrap(), s, "fe64 signature differs");
    assert_eq!(sign_fe32(msg, sk).unwrap(), s, "fe32 signature differs");
    s
}

/// Ed25519 verdict through the public function and both field implementations.
fn ver_all(sig: &[u8], msg: &[u8], pk: &[u8]) -> bool {
    let v = verify(sig, msg, pk);
    assert_eq!(verify_fe64(sig, msg, pk), v, "fe64 verdict differs");
    assert_eq!(verify_fe32(sig, msg, pk), v, "fe32 verdict differs");
    v
}

#[test]
fn rfc8032() {
    let (mut n_pure, mut n_ctx, mut n_ph, mut n_1023, mut n_64) = (0, 0, 0, 0, 0);
    for line in read("rfc8032.txt").lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        assert!(f.len() >= 6, "bad line: {line}");
        let (sk, pk, msg, ctx, sig) = (hx(f[1]), hx(f[2]), hx(f[3]), hx(f[4]), hx(f[5]));
        assert_eq!((sk.len(), pk.len(), sig.len()), (32, 32, 64));
        assert_eq!(pubkey(&sk), pk, "public key");
        assert_eq!(keypair_derand(&sk).unwrap(), (pk.clone(), sk.clone()));
        match f[0] {
            "ed25519" => {
                assert!(ctx.is_empty());
                assert_eq!(sig_all(&msg, &sk), sig, "signature, mlen {}", msg.len());
                assert!(ver_all(&sig, &msg, &pk));
                assert!(!verify_ph(&sig, &msg, &[], &pk), "pure accepted as ph");
                assert!(!verify_ctx(&sig, &msg, b"a", &pk), "pure accepted as ctx");
                if !msg.is_empty() {
                    let mut m2 = msg.clone();
                    m2[msg.len() / 2] ^= 0x20;
                    assert!(!ver_all(&sig, &m2, &pk), "modified message accepted");
                    assert!(!ver_all(&sig, &msg[..msg.len() - 1], &pk), "truncated message accepted");
                }
                n_pure += 1;
                n_1023 += (msg.len() == 1023) as u32;
                n_64 += (msg.len() == 64) as u32;
            }
            "ed25519ctx" => {
                assert_eq!(sign_ctx(&msg, &ctx, &sk).unwrap(), sig);
                assert!(verify_ctx(&sig, &msg, &ctx, &pk));
                assert!(!verify(&sig, &msg, &pk), "ctx accepted as pure");
                assert!(!verify_ph(&sig, &msg, &ctx, &pk), "ctx accepted as ph");
                let mut c2 = ctx.clone();
                c2[0] ^= 1;
                assert!(!verify_ctx(&sig, &msg, &c2, &pk), "other context accepted");
                if ctx.len() > 1 {
                    assert!(!verify_ctx(&sig, &msg, &ctx[..ctx.len() - 1], &pk));
                }
                n_ctx += 1;
            }
            "ed25519ph" => {
                assert_eq!(sign_ph(&msg, &ctx, &sk).unwrap(), sig);
                assert!(verify_ph(&sig, &msg, &ctx, &pk));
                assert!(!verify(&sig, &msg, &pk), "ph accepted as pure");
                assert!(!verify_ph(&sig, &msg, b"a", &pk), "ph with another context accepted");
                n_ph += 1;
            }
            other => panic!("unknown algorithm {other}"),
        }
    }
    assert_eq!((n_pure, n_ctx, n_ph), (5, 4, 1));
    assert_eq!((n_1023, n_64), (1, 1), "the 1023-byte and the SHA(abc) vector must be present");
}

/// The value of `"key": "value"` on a line of the Wycheproof file (one key per line).
fn wp_value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let rest = &line[line.find(key)? + key.len()..];
    let rest = &rest[rest.find('"')? + 1..];
    Some(&rest[..rest.find('"')?])
}

#[test]
fn wycheproof() {
    // verdicts for the "acceptable" cases
    let mut verdict: HashMap<u32, bool> = HashMap::new();
    for line in read("wycheproof_acceptable_verdicts.txt").lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        let v = match f[1] {
            "accept" => true,
            "reject" => false,
            other => panic!("bad verdict {other}"),
        };
        verdict.insert(f[0].parse().unwrap(), v);
    }
    assert_eq!(verdict.len(), 29);
    assert_eq!(verdict.values().filter(|v| **v).count(), 21);

    struct Case {
        tcid: u32,
        msg: Option<Vec<u8>>,
        sig: Option<Vec<u8>>,
        result: Option<String>,
    }
    let (mut total, mut valid, mut invalid, mut acceptable, mut acc_accept, mut groups) = (0, 0, 0, 0, 0, 0);
    let mut declared: Option<u32> = None;
    let mut pk: Option<Vec<u8>> = None;
    let mut cur: Option<Case> = None;
    let mut run = |c: Case, pk: &Option<Vec<u8>>| {
        let pk = pk.as_ref().expect("case without a public key");
        let (msg, sig, result) = (c.msg.expect("msg"), c.sig.expect("sig"), c.result.expect("result"));
        total += 1;
        let want = match result.as_str() {
            "valid" => {
                valid += 1;
                true
            }
            "invalid" => {
                invalid += 1;
                false
            }
            "acceptable" => {
                acceptable += 1;
                let v = *verdict.get(&c.tcid).unwrap_or_else(|| panic!("tcId {}: no verdict", c.tcid));
                acc_accept += v as u32;
                v
            }
            other => panic!("tcId {}: result {other}", c.tcid),
        };
        assert_eq!(ver_all(&sig, &msg, pk), want, "wycheproof tcId {}", c.tcid);
    };
    let text = read("wycheproof_ed25519_test.json");
    for line in text.lines() {
        if line.contains("\"numberOfTests\"") {
            declared = line.split(':').nth(1).and_then(|v| v.trim().trim_end_matches(',').parse().ok());
        } else if let Some(v) = wp_value(line, "\"pk\":") {
            // a new group: the last case of the previous group belongs to the previous key
            if let Some(c) = cur.take() {
                run(c, &pk);
            }
            pk = Some(hex::decode(v));
            groups += 1;
        } else if line.contains("\"tcId\"") {
            if let Some(c) = cur.take() {
                run(c, &pk);
            }
            let id = line.split(':').nth(1).unwrap().trim().trim_end_matches(',').parse().unwrap();
            cur = Some(Case { tcid: id, msg: None, sig: None, result: None });
        } else if let Some(c) = cur.as_mut() {
            if let Some(v) = wp_value(line, "\"msg\":") {
                c.msg = Some(hex::decode(v));
            } else if let Some(v) = wp_value(line, "\"sig\":") {
                c.sig = Some(hex::decode(v));
            } else if let Some(v) = wp_value(line, "\"result\":") {
                c.result = Some(v.to_string());
            }
        }
    }
    if let Some(c) = cur.take() {
        run(c, &pk);
    }
    assert_eq!(declared, Some(210));
    // counts of the pinned upstream file: a scanner that misses fields fails here
    assert_eq!((total, groups, valid, invalid, acceptable, acc_accept), (210, 111, 117, 64, 29, 21));
}

fn verify_file(name: &str, want_cases: usize, want_accept: usize) {
    let (mut n, mut n_acc) = (0, 0);
    for line in read(name).lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.first().copied() != Some("verify") {
            continue;
        }
        assert!(f.len() >= 5, "{name}: bad line");
        let (pk, msg, sig) = (hx(f[1]), hx(f[2]), hx(f[3]));
        let accept = match f[4] {
            "accept" => true,
            "reject" => false,
            other => panic!("{name}: bad verdict {other}"),
        };
        n += 1;
        n_acc += accept as usize;
        assert_eq!(ver_all(&sig, &msg, &pk), accept, "{name} case {n}: {line}");
    }
    assert_eq!((n, n_acc), (want_cases, want_accept), "{name}: number of cases");
}

#[test]
fn speccheck() {
    verify_file("speccheck.txt", 12, 1);
}

#[test]
fn edge_oracle() {
    verify_file("edge_oracle.txt", 97, 12);
}

#[test]
fn crosscheck_openssl() {
    let mut n = 0;
    for line in read("crosscheck_openssl.txt").lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.first().copied() != Some("sign") {
            continue;
        }
        assert_eq!(f.len(), 5);
        let (seed, pk, msg, sig) = (hx(f[1]), hx(f[2]), hx(f[3]), hx(f[4]));
        n += 1;
        assert_eq!(pubkey(&seed), pk, "crosscheck case {n}: public key");
        assert_eq!(sig_all(&msg, &seed), sig, "crosscheck case {n}: signature");
        assert!(ver_all(&sig, &msg, &pk), "crosscheck case {n}: verify");
    }
    assert_eq!(n, 212);
}

/// RFC 8410 Sec. 10: the example key pair (private key of Sec. 10.3, public key of Sec. 10.1),
/// typed in from the RFC text. `nc_keys` decodes these keys without any arithmetic; that the
/// two belong together is checked here.
#[test]
fn rfc8410_pair() {
    let seed = hex::decode("d4ee72dbf913584ad5b6d8f1f769f8ad3afe7c28cbf1d4fbe097a88f44755842");
    let public = hex::decode("19bf44096984cdfe8541bac167dc3b96c85086aa30b6b6cb0c5c38ad703166e1");
    assert_eq!(pubkey(&seed), public);
    assert!(ver_all(&sig_all(&public, &seed), &public, &public));
}

fn xorshift_hook(seed: u64) {
    let mut s = seed;
    nc_common::set_randombytes_hook(Some(Box::new(move |buf: &mut [u8]| {
        for b in buf.iter_mut() {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            *b = (s >> 24) as u8;
        }
    })));
}

#[test]
fn api_and_round_trip() {
    assert_eq!((PUBLICKEYBYTES, SECRETKEYBYTES, SEEDBYTES, BYTES, CTX_MAXBYTES), (32, 32, 32, 64, 255));
    let msg = b"libnewciphers Ed25519 API test message";
    let ctx = [0x43u8; 256];

    // wrong lengths
    for n in [0usize, 1, 31, 33, 64] {
        let k = vec![1u8; n];
        assert_eq!(public_from_private(&k), Err(NcError::InvalidLength));
        assert_eq!(keypair_derand(&k), Err(NcError::InvalidLength));
        assert_eq!(sign(msg, &k), Err(NcError::InvalidLength));
        assert_eq!(sign_ctx(msg, b"c", &k), Err(NcError::InvalidLength));
        assert_eq!(sign_ph(msg, b"", &k), Err(NcError::InvalidLength));
    }
    let sk = [1u8; 32];
    let pk = public_from_private(&sk).unwrap();
    let sig = sign(msg, &sk).unwrap();
    assert_eq!(sig.len(), BYTES);
    assert_eq!(sign(msg, &sk).unwrap(), sig, "signing is deterministic");
    assert!(verify(&sig, msg, &pk));
    let mut long = sig.clone();
    long.extend_from_slice(&[0u8; 70]);
    for n in 0..=130usize {
        if n != 64 {
            assert!(!verify(&long[..n], msg, &pk), "verify accepted a signature of {n} bytes");
        }
    }
    for n in [0usize, 31, 33] {
        assert!(!verify(&sig, msg, &vec![0x58u8; n]), "verify accepted a public key of {n} bytes");
    }
    // empty message
    let s0 = sign(b"", &sk).unwrap();
    assert!(verify(&s0, b"", &pk) && !verify(&s0, b"x", &pk));

    // context rules: Ed25519ctx needs 1..=255 bytes, Ed25519ph 0..=255
    assert_eq!(sign_ctx(msg, b"", &sk), Err(NcError::InvalidLength));
    assert_eq!(sign_ctx(msg, &ctx, &sk), Err(NcError::InvalidLength));
    assert_eq!(sign_ph(msg, &ctx, &sk), Err(NcError::InvalidLength));
    let sc = sign_ctx(msg, &ctx[..255], &sk).unwrap();
    assert!(verify_ctx(&sc, msg, &ctx[..255], &pk));
    assert!(!verify_ctx(&sc, msg, &ctx[..254], &pk));
    assert!(!verify_ctx(&sc, msg, &ctx, &pk));
    assert!(!verify_ctx(&sc, msg, b"", &pk));
    assert!(!verify_ph(&sc, msg, &ctx[..255], &pk));
    assert!(!verify(&sc, msg, &pk));
    let sp = sign_ph(msg, b"", &sk).unwrap();
    assert!(verify_ph(&sp, msg, b"", &pk));
    assert!(!verify_ph(&sp, msg, b"C", &pk));
    assert!(!verify_ph(&sp, msg, &ctx, &pk));
    assert!(!verify(&sp, msg, &pk));
    let sp = sign_ph(msg, &ctx[..255], &sk).unwrap();
    assert!(verify_ph(&sp, msg, &ctx[..255], &pk));
    let sp = sign_ph(b"", b"C", &sk).unwrap();
    assert!(verify_ph(&sp, b"", b"C", &pk));

    // the private key is the RNG output (the seed)
    nc_common::set_randombytes_hook(Some(Box::new(|buf: &mut [u8]| buf.fill(0xFF))));
    let (_, sk) = keypair().unwrap();
    assert_eq!(sk, vec![0xFF; 32]);

    xorshift_hook(0x243F_6A88_85A3_08D3);
    for i in 0..16usize {
        let m: Vec<u8> = (0..i * 9).map(|j| (j * 7 + i) as u8).collect();
        let (pk, sk) = keypair().unwrap();
        let (pk2, sk2) = keypair().unwrap();
        assert!(sk != sk2 && pk != pk2);
        assert_eq!(pubkey(&sk), pk);
        assert_eq!(keypair_derand(&sk).unwrap(), (pk.clone(), sk.clone()));
        let sig = sig_all(&m, &sk);
        assert!(ver_all(&sig, &m, &pk), "round trip {i}");
        assert_eq!(sig[63] & 0xE0, 0, "the three top bits of S must be zero");
        assert!(!ver_all(&sig, &m, &pk2), "verify under another key");
        let mut m2 = m.clone();
        m2.push(0);
        assert!(!verify(&sig, &m2, &pk), "longer message accepted");
        if !m.is_empty() {
            assert!(!verify(&sig, &m[..m.len() - 1], &pk), "shorter message accepted");
            let last = m.len() - 1;
            m2.truncate(m.len());
            m2[last] ^= 1;
            assert!(!verify(&sig, &m2, &pk), "modified message accepted");
        }
    }

    // tampering: every bit of the signature and of the public key
    let (pk, sk) = keypair().unwrap();
    let sig = sign(msg, &sk).unwrap();
    for i in 0..512usize {
        let mut s = sig.clone();
        s[i >> 3] ^= 1 << (i & 7);
        assert!(!verify(&s, msg, &pk), "signature bit {i} flipped: accepted");
    }
    for i in 0..256usize {
        let mut p = pk.clone();
        p[i >> 3] ^= 1 << (i & 7);
        assert!(!verify(&sig, msg, &p), "public key bit {i} flipped: accepted");
    }
    for i in (0..256usize).step_by(7) {
        let mut k = sk.clone();
        k[i >> 3] ^= 1 << (i & 7);
        assert_ne!(public_from_private(&k).unwrap(), pk);
        let s = sign(msg, &k).unwrap();
        assert!(s != sig && !verify(&s, msg, &pk), "seed bit {i}");
    }
    nc_common::set_randombytes_hook(None);

    // system RNG
    let (pk, sk) = keypair().unwrap();
    let (pk2, sk2) = keypair().unwrap();
    assert_ne!(sk, sk2);
    let sig = sign(msg, &sk).unwrap();
    assert!(verify(&sig, msg, &pk) && !verify(&sig, msg, &pk2));
}

#[test]
fn rng_failure_is_propagated() {
    nc_common::set_randombytes_try_hook(Some(Box::new(|buf: &mut [u8]| {
        buf.fill(0x5A);
        Err(NcError::Rng)
    })));
    assert_eq!(keypair(), Err(NcError::Rng));
    // signing and verifying draw no randomness
    let sk = [7u8; 32];
    let pk = public_from_private(&sk).unwrap();
    let sig = sign(b"m", &sk).unwrap();
    assert!(verify(&sig, b"m", &pk));
    nc_common::set_randombytes_try_hook(None);
    assert!(keypair().is_ok());
}
