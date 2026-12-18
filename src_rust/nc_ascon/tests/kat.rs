//! Ascon tests, mirroring `tests/test_ascon.c`: the upstream LWC KAT files in
//! `tests/kat/ascon/` (AEAD128 1089, Hash256 257, XOF128 257, CXOF128 1089 vectors) plus
//! round trip, tamper and argument checks.

use nc_ascon::*;
use nc_common::{hex, randombytes, NcError};
use std::collections::HashMap;

/// Reads a LWC KAT file: records of `Name = HEX` lines separated by blank lines.
fn records(name: &str) -> Vec<HashMap<String, Vec<u8>>> {
    let path = format!("{}/../../tests/kat/ascon/{}", env!("CARGO_MANIFEST_DIR"), name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot open {path}: {e}"));
    let mut out = Vec::new();
    let mut cur: HashMap<String, Vec<u8>> = HashMap::new();
    for line in text.lines().chain(std::iter::once("")) {
        let line = line.trim();
        if line.is_empty() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            continue;
        }
        let (k, v) = line.split_once('=').expect("Name = value");
        let (k, v) = (k.trim(), v.trim());
        if k == "Count" {
            assert_eq!(v.parse::<usize>().unwrap(), out.len() + 1, "{name}: Count out of sequence");
            cur.insert(k.to_string(), Vec::new());
        } else {
            cur.insert(k.to_string(), hex::decode(v));
        }
    }
    out
}

#[test]
fn kat_aead128() {
    let recs = records("LWC_AEAD_KAT_128_128.txt");
    for (n, r) in recs.iter().enumerate() {
        let (k, nn, p, a, c) = (&r["Key"], &r["Nonce"], &r["PT"], &r["AD"], &r["CT"]);
        let out = ascon_aead128_encrypt(p, a, nn, k).unwrap();
        assert_eq!(&out, c, "AEAD KAT encrypt mismatch at vector {}", n + 1);
        let pt = ascon_aead128_decrypt(c, a, nn, k).unwrap();
        assert_eq!(&pt, p, "AEAD KAT decrypt mismatch at vector {}", n + 1);
        let mut bad = c.clone();
        bad[(n * 7) % c.len()] ^= 0x01;
        assert_eq!(ascon_aead128_decrypt(&bad, a, nn, k), Err(NcError::VerificationFailed), "AEAD tampered accepted at {}", n + 1);
    }
    assert_eq!(recs.len(), 1089);
}

#[test]
fn kat_hash256() {
    let recs = records("LWC_HASH_KAT_128_256.txt");
    for (n, r) in recs.iter().enumerate() {
        let (m, d) = (&r["Msg"], &r["MD"]);
        assert_eq!(d.len(), ASCON_HASH256_BYTES);
        assert_eq!(&ascon_hash256(m).unwrap()[..], &d[..], "Hash256 mismatch at vector {}", n + 1);
    }
    assert_eq!(recs.len(), 257);
}

/// XOF128 (`cxof == false`) and CXOF128 vectors, plus: a shorter output is a prefix.
fn kat_xof(file: &str, cxof: bool) -> usize {
    let recs = records(file);
    for (n, r) in recs.iter().enumerate() {
        let (m, d) = (&r["Msg"], &r["MD"]);
        let z = r.get("Z");
        assert_eq!(z.is_some(), cxof, "{file}: field Z");
        let run = |out: &mut [u8]| {
            if cxof {
                ascon_cxof128(out, m, z.unwrap()).unwrap()
            } else {
                ascon_xof128(out, m).unwrap()
            }
        };
        let mut out = vec![0u8; d.len()];
        run(&mut out);
        assert_eq!(&out, d, "{file} mismatch at vector {}", n + 1);
        let sl = n % 63 + 1;
        let mut short = vec![0u8; sl + 1];
        run(&mut short[..sl]);
        assert!(short[..sl] == d[..sl] && short[sl] == 0, "{file} prefix mismatch at {}", n + 1);
    }
    recs.len()
}

#[test]
fn kat_xof128() {
    assert_eq!(kat_xof("LWC_XOF_KAT_128_512.txt", false), 257);
}

#[test]
fn kat_cxof128() {
    assert_eq!(kat_xof("LWC_CXOF_KAT_128_512.txt", true), 1089);
}

fn rnd(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    randombytes(&mut v).unwrap();
    v
}

#[test]
fn roundtrip_and_tamper() {
    let fail = Err(NcError::VerificationFailed);
    for it in 0..200usize {
        let (mlen, adlen) = (it * 37 % 300, it * 11 % 64);
        let (mut k, mut nn, m, mut ad) = (rnd(16), rnd(16), rnd(mlen), rnd(adlen));
        let mut c = ascon_aead128_encrypt(&m, &ad, &nn, &k).unwrap();
        assert_eq!(c.len(), mlen + 16);
        assert_eq!(ascon_aead128_decrypt(&c, &ad, &nn, &k).unwrap(), m);
        // tamper ciphertext/tag, AD, nonce, key
        let clen = c.len();
        c[it % clen] ^= 0x80;
        assert_eq!(ascon_aead128_decrypt(&c, &ad, &nn, &k), fail, "tampered ct accepted");
        c[it % clen] ^= 0x80;
        // every tag byte is checked
        for i in 0..16 {
            c[mlen + i] ^= 1 << (i % 8);
            assert_eq!(ascon_aead128_decrypt(&c, &ad, &nn, &k), fail, "tampered tag byte {i} accepted");
            c[mlen + i] ^= 1 << (i % 8);
        }
        if adlen > 0 {
            ad[0] ^= 1;
            assert_eq!(ascon_aead128_decrypt(&c, &ad, &nn, &k), fail, "tampered ad accepted");
            ad[0] ^= 1;
        }
        nn[15] ^= 1;
        assert_eq!(ascon_aead128_decrypt(&c, &ad, &nn, &k), fail, "wrong nonce accepted");
        nn[15] ^= 1;
        k[0] ^= 1;
        assert_eq!(ascon_aead128_decrypt(&c, &ad, &nn, &k), fail, "wrong key accepted");
    }
}

#[test]
fn argument_checks() {
    let e = Err(NcError::InvalidLength);
    let cs = [0u8; 300];
    let mut out = [0u8; 32];
    assert_eq!(ascon_cxof128(&mut out, &cs[..1], &cs[..256]), Ok(()), "cxof cs=256 must be accepted");
    assert_eq!(ascon_cxof128(&mut out, &cs[..1], &cs[..257]), e, "cxof cs>256 must be rejected");
    assert_eq!(ascon_cxof128(&mut [], &cs[..1], &cs[..257]), e);
    // zero-length output is allowed and writes nothing
    assert_eq!(ascon_xof128(&mut [], b"x"), Ok(()));
    assert_eq!(ascon_cxof128(&mut [], b"x", b"y"), Ok(()));
    let (k, n) = ([0u8; 16], [0u8; 16]);
    assert_eq!(ascon_aead128_decrypt(&cs[..15], &[], &n, &k), Err(NcError::InvalidLength), "short ct must fail");
    assert_eq!(ascon_aead128_decrypt(&cs[..0], &[], &n, &k), Err(NcError::InvalidLength));
    for bad in [0usize, 15, 17, 32] {
        assert_eq!(ascon_aead128_encrypt(b"m", &[], &n, &cs[..bad]), Err(NcError::InvalidLength), "key length {bad}");
        assert_eq!(ascon_aead128_encrypt(b"m", &[], &cs[..bad], &k), Err(NcError::InvalidLength), "nonce length {bad}");
        assert_eq!(ascon_aead128_decrypt(&cs[..20], &[], &n, &cs[..bad]), Err(NcError::InvalidLength));
        assert_eq!(ascon_aead128_decrypt(&cs[..20], &[], &cs[..bad], &k), Err(NcError::InvalidLength));
    }
    // empty message: the ciphertext is the tag alone
    let c = ascon_aead128_encrypt(&[], &[], &n, &k).unwrap();
    assert_eq!(c.len(), 16);
    assert_eq!(ascon_aead128_decrypt(&c, &[], &n, &k).unwrap(), Vec::<u8>::new());
    // Hash256 differs from XOF128 and CXOF128 with an empty customization string
    let mut x = [0u8; 32];
    ascon_xof128(&mut x, b"abc").unwrap();
    let mut cx = [0u8; 32];
    ascon_cxof128(&mut cx, b"abc", &[]).unwrap();
    let h = ascon_hash256(b"abc").unwrap();
    assert!(h != x && h != cx && x != cx);
}
