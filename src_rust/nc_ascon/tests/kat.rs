//! Ascon tests, mirroring `tests/test_ascon.c`: the upstream LWC KAT files in
//! `tests/kat/ascon/` (AEAD128 1089, Hash256 1025, XOF128 1025, CXOF128 1089 vectors) plus
//! round trip, tamper and argument checks.

use nc_ascon::*;
use nc_common::{hex, randombytes, NcError};
use std::collections::HashMap;

/// Reads a LWC KAT file: records of `Name = HEX` lines separated by blank lines.
fn records(name: &str) -> Vec<HashMap<String, Vec<u8>>> {
    let path = format!(
        "{}/../../tests/kat/ascon/{}",
        env!("CARGO_MANIFEST_DIR"),
        name
    );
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
            assert_eq!(
                v.parse::<usize>().unwrap(),
                out.len() + 1,
                "{name}: Count out of sequence"
            );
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
        assert_eq!(
            ascon_aead128_decrypt(&bad, a, nn, k),
            Err(NcError::VerificationFailed),
            "AEAD tampered accepted at {}",
            n + 1
        );
    }
    assert_eq!(recs.len(), 1089);
}

#[test]
fn kat_hash256() {
    let recs = records("LWC_HASH_KAT_128_256.txt");
    for (n, r) in recs.iter().enumerate() {
        let (m, d) = (&r["Msg"], &r["MD"]);
        assert_eq!(d.len(), ASCON_HASH256_BYTES);
        assert_eq!(
            &ascon_hash256(m).unwrap()[..],
            &d[..],
            "Hash256 mismatch at vector {}",
            n + 1
        );
    }
    assert_eq!(recs.len(), 1025);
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
        assert!(
            short[..sl] == d[..sl] && short[sl] == 0,
            "{file} prefix mismatch at {}",
            n + 1
        );
    }
    recs.len()
}

#[test]
fn kat_xof128() {
    assert_eq!(kat_xof("LWC_XOF_KAT_128_512.txt", false), 1025);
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
        assert_eq!(
            ascon_aead128_decrypt(&c, &ad, &nn, &k),
            fail,
            "tampered ct accepted"
        );
        c[it % clen] ^= 0x80;
        // every tag byte is checked
        for i in 0..16 {
            c[mlen + i] ^= 1 << (i % 8);
            assert_eq!(
                ascon_aead128_decrypt(&c, &ad, &nn, &k),
                fail,
                "tampered tag byte {i} accepted"
            );
            c[mlen + i] ^= 1 << (i % 8);
        }
        if adlen > 0 {
            ad[0] ^= 1;
            assert_eq!(
                ascon_aead128_decrypt(&c, &ad, &nn, &k),
                fail,
                "tampered ad accepted"
            );
            ad[0] ^= 1;
        }
        nn[15] ^= 1;
        assert_eq!(
            ascon_aead128_decrypt(&c, &ad, &nn, &k),
            fail,
            "wrong nonce accepted"
        );
        nn[15] ^= 1;
        k[0] ^= 1;
        assert_eq!(
            ascon_aead128_decrypt(&c, &ad, &nn, &k),
            fail,
            "wrong key accepted"
        );
    }
}

#[test]
fn argument_checks() {
    let e = Err(NcError::InvalidLength);
    let cs = [0u8; 300];
    let mut out = [0u8; 32];
    assert_eq!(
        ascon_cxof128(&mut out, &cs[..1], &cs[..256]),
        Ok(()),
        "cxof cs=256 must be accepted"
    );
    assert_eq!(
        ascon_cxof128(&mut out, &cs[..1], &cs[..257]),
        e,
        "cxof cs>256 must be rejected"
    );
    assert_eq!(ascon_cxof128(&mut [], &cs[..1], &cs[..257]), e);
    // zero-length output is allowed and writes nothing
    assert_eq!(ascon_xof128(&mut [], b"x"), Ok(()));
    assert_eq!(ascon_cxof128(&mut [], b"x", b"y"), Ok(()));
    let (k, n) = ([0u8; 16], [0u8; 16]);
    assert_eq!(
        ascon_aead128_decrypt(&cs[..15], &[], &n, &k),
        Err(NcError::InvalidLength),
        "short ct must fail"
    );
    assert_eq!(
        ascon_aead128_decrypt(&cs[..0], &[], &n, &k),
        Err(NcError::InvalidLength)
    );
    for bad in [0usize, 15, 17, 32] {
        assert_eq!(
            ascon_aead128_encrypt(b"m", &[], &n, &cs[..bad]),
            Err(NcError::InvalidLength),
            "key length {bad}"
        );
        assert_eq!(
            ascon_aead128_encrypt(b"m", &[], &cs[..bad], &k),
            Err(NcError::InvalidLength),
            "nonce length {bad}"
        );
        assert_eq!(
            ascon_aead128_decrypt(&cs[..20], &[], &n, &cs[..bad]),
            Err(NcError::InvalidLength)
        );
        assert_eq!(
            ascon_aead128_decrypt(&cs[..20], &[], &cs[..bad], &k),
            Err(NcError::InvalidLength)
        );
    }
    // empty message: the ciphertext is the tag alone
    let c = ascon_aead128_encrypt(&[], &[], &n, &k).unwrap();
    assert_eq!(c.len(), 16);
    assert_eq!(
        ascon_aead128_decrypt(&c, &[], &n, &k).unwrap(),
        Vec::<u8>::new()
    );
    // Hash256 differs from XOF128 and CXOF128 with an empty customization string
    let mut x = [0u8; 32];
    ascon_xof128(&mut x, b"abc").unwrap();
    let mut cx = [0u8; 32];
    ascon_cxof128(&mut cx, b"abc", &[]).unwrap();
    let h = ascon_hash256(b"abc").unwrap();
    assert!(h != x && h != cx && x != cx);
}

const STEPS: [usize; 8] = [1, 3, 7, 8, 9, 16, 61, 4096];

/// The chunk sizes used for vector `n` with a message of `mlen` bytes: all of them for short
/// messages and for every 16th vector, two otherwise.
fn steps_for(n: usize, mlen: usize) -> Vec<usize> {
    let all: Vec<usize> = (0..STEPS.len())
        .map(|i| STEPS[(i + n) % STEPS.len()])
        .collect();
    if mlen > 64 && n % 16 != 0 {
        all[..2].to_vec()
    } else {
        all
    }
}

#[test]
fn incremental_hash256_kat() {
    let recs = records("LWC_HASH_KAT_128_256.txt");
    for (n, r) in recs.iter().enumerate() {
        let (m, d) = (&r["Msg"], &r["MD"]);
        for st in steps_for(n, m.len()) {
            let mut h = AsconHash256::new();
            for c in m.chunks(st) {
                h.update(c);
            }
            let copy = h.clone();
            assert_eq!(
                &h.finalize()[..],
                &d[..],
                "Hash256 incremental (step {st}) at vector {}",
                n + 1
            );
            assert_eq!(
                &copy.finalize()[..],
                &d[..],
                "Hash256 cloned state at vector {}",
                n + 1
            );
        }
    }
    assert_eq!(recs.len(), 1025);
}

fn incremental_xof(file: &str, cxof: bool) -> usize {
    let recs = records(file);
    for (n, r) in recs.iter().enumerate() {
        let (m, d) = (&r["Msg"], &r["MD"]);
        for st in steps_for(n, m.len()) {
            let mut out = vec![0u8; d.len()];
            if cxof {
                let mut x = AsconCxof128::new(&r["Z"]).unwrap();
                for c in m.chunks(st) {
                    x.absorb(c).unwrap();
                }
                for o in out.chunks_mut(st) {
                    x.squeeze(o);
                }
                assert_eq!(
                    x.absorb(b"x"),
                    Err(NcError::InvalidInput),
                    "absorb after squeeze"
                );
            } else {
                let mut x = AsconXof128::new();
                for c in m.chunks(st) {
                    x.absorb(c).unwrap();
                }
                for o in out.chunks_mut(st) {
                    x.squeeze(o);
                }
                assert_eq!(
                    x.absorb(b"x"),
                    Err(NcError::InvalidInput),
                    "absorb after squeeze"
                );
            }
            assert_eq!(
                &out,
                d,
                "{file} incremental (step {st}) at vector {}",
                n + 1
            );
        }
    }
    recs.len()
}

#[test]
fn incremental_xof128_kat() {
    assert_eq!(incremental_xof("LWC_XOF_KAT_128_512.txt", false), 1025);
}

#[test]
fn incremental_cxof128_kat() {
    assert_eq!(incremental_xof("LWC_CXOF_KAT_128_512.txt", true), 1089);
}

#[test]
fn incremental_edge_cases() {
    // empty input, empty pieces, squeeze of nothing
    assert_eq!(AsconHash256::new().finalize(), ascon_hash256(b"").unwrap());
    assert_eq!(
        AsconHash256::default().finalize(),
        ascon_hash256(b"").unwrap()
    );
    let mut x = AsconXof128::default();
    x.absorb(b"").unwrap();
    x.squeeze(&mut []);
    assert_eq!(x.absorb(b"a"), Err(NcError::InvalidInput));
    let (mut a, mut b) = ([0u8; 64], [0u8; 64]);
    x.squeeze(&mut a);
    ascon_xof128(&mut b, b"").unwrap();
    assert_eq!(a, b);
    // customization string limit
    assert!(AsconCxof128::new(&[0u8; 257]).is_err());
    let mut c = AsconCxof128::new(&[0u8; 256]).unwrap();
    c.squeeze(&mut a[..32]);
    ascon_cxof128(&mut b[..32], b"", &[0u8; 256]).unwrap();
    assert_eq!(a[..32], b[..32]);
}

/// SP 800-232 Sec. 4.2 options on every AEAD KAT vector: `_ex` with a 16-byte key and tag is
/// plain Ascon-AEAD128; a truncated tag is the leftmost bytes; nonce masking is
/// Ascon-AEAD128 under K1 with the nonce N xor K2.
#[test]
fn aead_options_kat() {
    let fail = Err(NcError::VerificationFailed);
    let recs = records("LWC_AEAD_KAT_128_128.txt");
    for (n, r) in recs.iter().enumerate() {
        let (k, nn, p, a, c) = (&r["Key"], &r["Nonce"], &r["PT"], &r["AD"], &r["CT"]);
        assert_eq!(
            &ascon_aead128_encrypt_ex(p, a, nn, k, 16).unwrap(),
            c,
            "_ex encrypt at {}",
            n + 1
        );
        assert_eq!(
            &ascon_aead128_decrypt_ex(c, a, nn, k, 16).unwrap(),
            p,
            "_ex decrypt at {}",
            n + 1
        );
        // truncation
        let taglen = 4 + n % 13;
        let mut ct = ascon_aead128_encrypt_ex(p, a, nn, k, taglen).unwrap();
        assert_eq!(
            &ct[..],
            &c[..p.len() + taglen],
            "truncated encrypt at {}",
            n + 1
        );
        assert_eq!(
            &ascon_aead128_decrypt_ex(&ct, a, nn, k, taglen).unwrap(),
            p,
            "truncated decrypt at {}",
            n + 1
        );
        for i in 0..taglen {
            ct[p.len() + i] ^= 0x10;
            assert_eq!(
                ascon_aead128_decrypt_ex(&ct, a, nn, k, taglen),
                fail,
                "bad tag byte {i} accepted at {}",
                n + 1
            );
            ct[p.len() + i] ^= 0x10;
        }
        // nonce masking
        let mut k32 = k.clone();
        k32.extend((0..16).map(|i| (0xC3 + 7 * i + n) as u8));
        let mn: Vec<u8> = nn.iter().zip(&k32[16..]).map(|(x, y)| x ^ y).collect();
        assert_eq!(
            &ascon_aead128_encrypt_ex(p, a, &mn, &k32, 16).unwrap(),
            c,
            "nonce-masked encrypt at {}",
            n + 1
        );
        assert_eq!(
            &ascon_aead128_decrypt_ex(c, a, &mn, &k32, 16).unwrap(),
            p,
            "nonce-masked decrypt at {}",
            n + 1
        );
        k32[16 + n % 16] ^= 1;
        assert_eq!(
            ascon_aead128_decrypt_ex(c, a, &mn, &k32, 16),
            fail,
            "wrong K2 accepted at {}",
            n + 1
        );
    }
    assert_eq!(recs.len(), 1089);
}

#[test]
fn aead_option_arguments() {
    let e = Err(NcError::InvalidLength);
    let (k, n) = ([1u8; 32], [2u8; 16]);
    for taglen in [0usize, 3, 17, 32] {
        assert_eq!(ascon_aead128_encrypt_ex(b"m", b"", &n, &k[..16], taglen), e);
        assert_eq!(
            ascon_aead128_decrypt_ex(&[0u8; 40], b"", &n, &k[..16], taglen),
            e
        );
    }
    for klen in [0usize, 15, 17, 24, 31] {
        assert_eq!(ascon_aead128_encrypt_ex(b"m", b"", &n, &k[..klen], 16), e);
    }
    assert_eq!(ascon_aead128_decrypt_ex(&[0u8; 7], b"", &n, &k, 8), e); // shorter than the tag
                                                                        // the plain functions still insist on a 16-byte key
    assert_eq!(ascon_aead128_encrypt(b"m", b"", &n, &k), e);
    assert_eq!(ascon_aead128_decrypt(&[0u8; 16], b"", &n, &k), e);
    let c = ascon_aead128_encrypt_ex(b"", b"", &n, &k, 4).unwrap();
    assert_eq!(c.len(), 4);
    assert_eq!(ascon_aead128_decrypt_ex(&c, b"", &n, &k, 4).unwrap(), b"");
}
