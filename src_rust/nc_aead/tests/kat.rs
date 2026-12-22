//! nc_aead tests, mirroring `tests/test_aead.c`. Vector files: `tests/kat/aead/` (sources in
//! its README.md): NIST CAVP GCM and KW/KWP, the McGrew-Viega GCM test cases, RFC 8439,
//! RFC 3394, RFC 5649 and Project Wycheproof.

use nc_aead::*;
use nc_common::{hex, set_randombytes_try_hook, NcError};
use std::collections::HashMap;

type Rec = HashMap<String, String>;

/// "name = value" records separated by blank lines; '#' and '[' lines are skipped; a line
/// without '=' (CAVP "FAIL") is a field with an empty value.
fn records(name: &str) -> Vec<Rec> {
    let path = format!(
        "{}/../../tests/kat/aead/{}",
        env!("CARGO_MANIFEST_DIR"),
        name
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot open {path}: {e}"));
    let mut out = Vec::new();
    let mut cur = Rec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            continue;
        }
        if line.starts_with('#') || line.starts_with('[') {
            continue;
        }
        match line.split_once('=') {
            Some((k, v)) => cur.insert(k.trim().to_string(), v.trim().to_string()),
            None => cur.insert(line.to_string(), String::new()),
        };
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn h(r: &Rec, k: &str) -> Vec<u8> {
    hex::decode(r.get(k).unwrap_or_else(|| panic!("field {k} missing")))
}

fn gcm_check(r: &Rec) {
    let (key, iv, aad, pt, ct, tag) = (
        h(r, "Key"),
        h(r, "IV"),
        h(r, "AAD"),
        h(r, "PT"),
        h(r, "CT"),
        h(r, "Tag"),
    );
    let mut out = vec![0u8; pt.len()];
    let mut otag = vec![0u8; tag.len()];
    aead_aes_gcm_encrypt_iv(&key, &iv, &aad, &pt, &mut out, &mut otag).unwrap();
    assert_eq!((&out, &otag), (&ct, &tag), "{r:?}");
    aead_aes_gcm_decrypt_iv(&key, &iv, &aad, &ct, &mut out, &tag).unwrap();
    assert_eq!(out, pt);
    if iv.len() == 12 {
        aead_aes_gcm_encrypt(&key, &iv, &aad, &pt, &mut out, &mut otag).unwrap();
        assert_eq!((&out, &otag), (&ct, &tag));
        let mut d = ct.clone();
        aead_aes_gcm_decrypt_in_place(&key, &iv, &aad, &mut d, &tag).unwrap();
        assert_eq!(d, pt);
        if tag.len() == 16 {
            let sealed = aead_aes_gcm_seal(&key, &iv, &aad, &pt).unwrap();
            assert_eq!(sealed, [ct.clone(), tag.clone()].concat());
            assert_eq!(aead_aes_gcm_open(&key, &iv, &aad, &sealed).unwrap(), pt);
        }
    }
}

#[test]
fn gcm_cavp_encrypt() {
    for ks in ["128", "192", "256"] {
        let recs = records(&format!("gcmEncryptExtIV{ks}.rsp"));
        assert_eq!(recs.len(), 1125);
        recs.iter().for_each(gcm_check);
    }
}

#[test]
fn gcm_cavp_decrypt() {
    for ks in ["128", "192", "256"] {
        let recs = records(&format!("gcmDecrypt{ks}.rsp"));
        assert_eq!(recs.len(), 1125);
        let mut nfail = 0;
        for r in &recs {
            let (key, iv, aad, ct, tag) = (
                h(r, "Key"),
                h(r, "IV"),
                h(r, "AAD"),
                h(r, "CT"),
                h(r, "Tag"),
            );
            let mut out = vec![0xA5u8; ct.len()];
            let res = aead_aes_gcm_decrypt_iv(&key, &iv, &aad, &ct, &mut out, &tag);
            if r.contains_key("FAIL") {
                nfail += 1;
                assert_eq!(res, Err(NcError::VerificationFailed));
                assert!(out.iter().all(|&b| b == 0));
            } else {
                res.unwrap();
                assert_eq!(out, h(r, "PT"));
            }
        }
        assert!(nfail > 0);
    }
}

#[test]
fn gcm_spec_test_cases() {
    let recs = records("gcm_spec_testcases.txt");
    assert_eq!(recs.len(), 18);
    recs.iter().for_each(gcm_check);
}

#[test]
fn wycheproof_aes_gcm() {
    let recs = records("wycheproof_aes_gcm_test.txt");
    assert_eq!(recs.len(), 316);
    let (mut nv, mut ni) = (0, 0);
    for r in &recs {
        let (key, iv, aad, msg, ct, tag) = (
            h(r, "key"),
            h(r, "iv"),
            h(r, "aad"),
            h(r, "msg"),
            h(r, "ct"),
            h(r, "tag"),
        );
        let mut out = vec![0xA5u8; ct.len()];
        let res = aead_aes_gcm_decrypt_iv(&key, &iv, &aad, &ct, &mut out, &tag);
        match r["result"].as_str() {
            "valid" => {
                nv += 1;
                res.unwrap_or_else(|e| panic!("tcId {}: {e:?}", r["tcId"]));
                assert_eq!(out, msg);
                let mut otag = [0u8; 16];
                aead_aes_gcm_encrypt_iv(&key, &iv, &aad, &msg, &mut out, &mut otag).unwrap();
                assert_eq!((out, otag.to_vec()), (ct, tag));
            }
            "invalid" => {
                ni += 1;
                assert!(res.is_err(), "tcId {} accepted", r["tcId"]);
                assert!(out.iter().all(|&b| b == 0));
            }
            other => panic!("unexpected result {other}"),
        }
    }
    assert_eq!((nv, ni), (229, 87));
}

#[test]
fn rfc8439_vectors() {
    let recs = records("rfc8439_vectors.txt");
    assert_eq!(recs.len(), 28);
    let mut per: HashMap<String, usize> = HashMap::new();
    for r in &recs {
        let ty = r["Type"].as_str();
        *per.entry(ty.to_string()).or_default() += 1;
        let key = h(r, "Key");
        let counter: u32 = r.get("Counter").map(|c| c.parse().unwrap()).unwrap_or(0);
        match ty {
            "block" | "keygen" => {
                let want = h(r, "Out");
                let mut out = vec![0u8; want.len()];
                aead_chacha20_xor(&key, &h(r, "Nonce"), counter, &mut out).unwrap();
                assert_eq!(out, want, "{}", r["Section"]);
            }
            "encrypt" => {
                let mut data = h(r, "In");
                aead_chacha20_xor(&key, &h(r, "Nonce"), counter, &mut data).unwrap();
                assert_eq!(data, h(r, "Out"), "{}", r["Section"]);
                aead_chacha20_xor(&key, &h(r, "Nonce"), counter, &mut data).unwrap();
                assert_eq!(data, h(r, "In"));
            }
            "poly1305" => {
                assert_eq!(
                    aead_poly1305(&key, &h(r, "In")).unwrap().to_vec(),
                    h(r, "Tag"),
                    "{}",
                    r["Section"]
                );
            }
            "aead" => {
                let (nonce, aad, pt, ct, tag) = (
                    h(r, "Nonce"),
                    h(r, "AAD"),
                    h(r, "PT"),
                    h(r, "CT"),
                    h(r, "Tag"),
                );
                let mut out = vec![0u8; pt.len()];
                let mut otag = [0u8; 16];
                aead_chacha20_poly1305_encrypt(&key, &nonce, &aad, &pt, &mut out, &mut otag)
                    .unwrap();
                assert_eq!((&out, &otag.to_vec()), (&ct, &tag));
                aead_chacha20_poly1305_decrypt(&key, &nonce, &aad, &ct, &mut out, &tag).unwrap();
                assert_eq!(out, pt);
                let sealed = aead_chacha20_poly1305_seal(&key, &nonce, &aad, &pt).unwrap();
                assert_eq!(sealed, [ct, tag].concat());
                assert_eq!(
                    aead_chacha20_poly1305_open(&key, &nonce, &aad, &sealed).unwrap(),
                    pt
                );
            }
            other => panic!("unknown type {other}"),
        }
    }
    assert_eq!(
        (
            per["block"],
            per["encrypt"],
            per["poly1305"],
            per["keygen"],
            per["aead"]
        ),
        (6, 4, 12, 4, 2)
    );
}

#[test]
fn wycheproof_chacha20_poly1305() {
    let recs = records("wycheproof_chacha20_poly1305_test.txt");
    assert_eq!(recs.len(), 325);
    let (mut nv, mut ni) = (0, 0);
    for r in &recs {
        let (key, iv, aad, msg, ct, tag) = (
            h(r, "key"),
            h(r, "iv"),
            h(r, "aad"),
            h(r, "msg"),
            h(r, "ct"),
            h(r, "tag"),
        );
        let mut out = vec![0xA5u8; ct.len()];
        let res = aead_chacha20_poly1305_decrypt(&key, &iv, &aad, &ct, &mut out, &tag);
        match r["result"].as_str() {
            "valid" => {
                nv += 1;
                res.unwrap_or_else(|e| panic!("tcId {}: {e:?}", r["tcId"]));
                assert_eq!(out, msg);
                let mut otag = [0u8; 16];
                aead_chacha20_poly1305_encrypt(&key, &iv, &aad, &msg, &mut out, &mut otag).unwrap();
                assert_eq!((out, otag.to_vec()), (ct, tag));
            }
            "invalid" => {
                ni += 1;
                assert!(res.is_err(), "tcId {} accepted", r["tcId"]);
                assert!(out.iter().all(|&b| b == 0));
                if iv.len() != 12 {
                    let mut otag = [0u8; 16];
                    assert!(aead_chacha20_poly1305_encrypt(
                        &key, &iv, &aad, &msg, &mut out, &mut otag
                    )
                    .is_err());
                }
            }
            other => panic!("unexpected result {other}"),
        }
    }
    assert_eq!((nv, ni), (256, 69));
}

fn wrap(kwp: bool, k: &[u8], p: &[u8]) -> Result<Vec<u8>, NcError> {
    if kwp {
        aead_aes_kwp_wrap(k, p)
    } else {
        aead_aes_kw_wrap(k, p)
    }
}

fn unwrap(kwp: bool, k: &[u8], c: &[u8]) -> Result<Vec<u8>, NcError> {
    if kwp {
        aead_aes_kwp_unwrap(k, c)
    } else {
        aead_aes_kw_unwrap(k, c)
    }
}

#[test]
fn kw_rfc_vectors() {
    let recs = records("rfc3394_rfc5649_vectors.txt");
    assert_eq!(recs.len(), 8);
    for r in &recs {
        let kwp = r["Alg"] == "KWP";
        let (k, p, c) = (h(r, "K"), h(r, "P"), h(r, "C"));
        assert_eq!(wrap(kwp, &k, &p).unwrap(), c, "{}", r["Section"]);
        assert_eq!(unwrap(kwp, &k, &c).unwrap(), p, "{}", r["Section"]);
    }
}

#[test]
fn kw_cavp() {
    for (alg, kwp) in [("KW", false), ("KWP", true)] {
        for ks in ["128", "192", "256"] {
            let recs = records(&format!("{alg}_AE_{ks}.txt"));
            assert_eq!(recs.len(), 100);
            for r in &recs {
                let (k, p, c) = (h(r, "K"), h(r, "P"), h(r, "C"));
                assert_eq!(wrap(kwp, &k, &p).unwrap(), c);
                assert_eq!(unwrap(kwp, &k, &c).unwrap(), p);
            }
            let recs = records(&format!("{alg}_AD_{ks}.txt"));
            assert_eq!(recs.len(), 100);
            let mut nfail = 0;
            for r in &recs {
                let (k, c) = (h(r, "K"), h(r, "C"));
                if r.contains_key("FAIL") {
                    nfail += 1;
                    assert_eq!(unwrap(kwp, &k, &c), Err(NcError::VerificationFailed));
                } else {
                    let p = h(r, "P");
                    assert_eq!(unwrap(kwp, &k, &c).unwrap(), p);
                    assert_eq!(wrap(kwp, &k, &p).unwrap(), c);
                }
            }
            assert_eq!(nfail, 20);
        }
    }
}

#[test]
fn kw_wycheproof() {
    for (name, kwp, total, counts) in [
        ("wycheproof_aes_wrap_test.txt", false, 165, (36, 126, 3)),
        ("wycheproof_aes_kwp_test.txt", true, 254, (77, 177, 0)),
    ] {
        let recs = records(name);
        assert_eq!(recs.len(), total);
        let (mut nv, mut ni, mut na) = (0, 0, 0);
        for r in &recs {
            let (k, p, c) = (h(r, "key"), h(r, "msg"), h(r, "ct"));
            let u = unwrap(kwp, &k, &c);
            let w = wrap(kwp, &k, &p);
            match r["result"].as_str() {
                "valid" => {
                    nv += 1;
                    assert_eq!(u.as_ref(), Ok(&p), "{name} tcId {}", r["tcId"]);
                    assert_eq!(w.as_ref(), Ok(&c), "{name} tcId {}", r["tcId"]);
                }
                "invalid" => {
                    ni += 1;
                    assert!(u.is_err(), "{name} tcId {} accepted", r["tcId"]);
                    assert_ne!(w.as_ref(), Ok(&c));
                }
                "acceptable" => {
                    na += 1; // either verdict, but never a wrong plaintext
                    if let Ok(got) = u {
                        assert_eq!(got, p);
                    }
                }
                other => panic!("unexpected result {other}"),
            }
        }
        assert_eq!((nv, ni, na), counts);
    }
}

fn fill(n: usize, seed: u32) -> Vec<u8> {
    let mut x = 0x9E37_79B9u32.wrapping_mul(seed + 1);
    (0..n)
        .map(|_| {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (x >> 24) as u8
        })
        .collect()
}

#[test]
fn round_trips() {
    for len in [
        0usize, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 257, 1000,
    ] {
        let pt = fill(len, len as u32);
        let nonce = fill(12, 7 + len as u32);
        let aad = fill(len * 7 % 41, 99 + len as u32);
        for kl in [16usize, 24, 32] {
            let key = fill(kl, 3 + kl as u32);
            let mut full = [0u8; 16];
            let mut ct = vec![0u8; len];
            aead_aes_gcm_encrypt(&key, &nonce, &aad, &pt, &mut ct, &mut full).unwrap();
            for tl in 12..=16 {
                let mut tag = vec![0u8; tl];
                let mut data = pt.clone();
                aead_aes_gcm_encrypt_in_place(&key, &nonce, &aad, &mut data, &mut tag).unwrap();
                assert_eq!(data, ct);
                assert_eq!(tag, full[..tl]); // a shorter tag is a prefix of the 16-byte tag
                aead_aes_gcm_decrypt_in_place(&key, &nonce, &aad, &mut data, &tag).unwrap();
                assert_eq!(data, pt);
            }
            let iv = fill(1 + len % 100, 5);
            let mut tag = [0u8; 16];
            let mut out = vec![0u8; len];
            aead_aes_gcm_encrypt_iv(&key, &iv, &aad, &pt, &mut ct, &mut tag).unwrap();
            aead_aes_gcm_decrypt_iv(&key, &iv, &aad, &ct, &mut out, &tag).unwrap();
            assert_eq!(out, pt);
            if len >= 16 && len % 8 == 0 {
                let c = aead_aes_kw_wrap(&key, &pt).unwrap();
                assert_eq!(c.len(), len + 8);
                assert_eq!(aead_aes_kw_unwrap(&key, &c).unwrap(), pt);
            }
            if len >= 1 {
                let c = aead_aes_kwp_wrap(&key, &pt).unwrap();
                assert_eq!(c.len(), aes_kwp_ctbytes(len));
                assert_eq!(aead_aes_kwp_unwrap(&key, &c).unwrap(), pt);
            }
        }
        let key = fill(32, 11 + len as u32);
        let mut tag = [0u8; 16];
        let mut data = pt.clone();
        aead_chacha20_poly1305_encrypt_in_place(&key, &nonce, &aad, &mut data, &mut tag).unwrap();
        let sealed = aead_chacha20_poly1305_seal(&key, &nonce, &aad, &pt).unwrap();
        assert_eq!(sealed, [data.clone(), tag.to_vec()].concat());
        aead_chacha20_poly1305_decrypt_in_place(&key, &nonce, &aad, &mut data, &tag).unwrap();
        assert_eq!(data, pt);
        assert_eq!(
            aead_chacha20_poly1305_open(&key, &nonce, &aad, &sealed).unwrap(),
            pt
        );
    }
}

#[test]
fn tamper() {
    let (key, mut nonce, mut aad, pt) = (fill(32, 1), fill(12, 2), fill(21, 3), fill(45, 4));
    for kl in [16usize, 24, 32] {
        for tl in [12usize, 14, 16] {
            let mut ct = vec![0u8; 45];
            let mut tag = vec![0u8; tl];
            aead_aes_gcm_encrypt(&key[..kl], &nonce, &aad, &pt, &mut ct, &mut tag).unwrap();
            let rejects = |nonce: &[u8], aad: &[u8], ct: &[u8], tag: &[u8]| {
                let mut out = vec![0xA5u8; ct.len()];
                let r = aead_aes_gcm_decrypt(&key[..kl], nonce, aad, ct, &mut out, tag);
                assert_eq!(r, Err(NcError::VerificationFailed));
                assert!(out.iter().all(|&b| b == 0));
            };
            for i in 0..8 * tl {
                tag[i / 8] ^= 1 << (i % 8);
                rejects(&nonce, &aad, &ct, &tag);
                tag[i / 8] ^= 1 << (i % 8);
            }
            for i in 0..ct.len() {
                ct[i] ^= 1;
                rejects(&nonce, &aad, &ct, &tag);
                ct[i] ^= 1;
            }
            for i in 0..aad.len() {
                aad[i] ^= 0x80;
                rejects(&nonce, &aad, &ct, &tag);
                aad[i] ^= 0x80;
            }
            for i in 0..12 {
                nonce[i] ^= 0x10;
                rejects(&nonce, &aad, &ct, &tag);
                nonce[i] ^= 0x10;
            }
            rejects(&nonce, &aad[..20], &ct, &tag);
            let mut out = vec![0u8; 45];
            aead_aes_gcm_decrypt(&key[..kl], &nonce, &aad, &ct, &mut out, &tag).unwrap();
            assert_eq!(out, pt);
        }
    }
    let mut sealed = aead_aes_gcm_seal(&key, &nonce, &aad, &pt).unwrap();
    for i in 0..sealed.len() {
        sealed[i] ^= 4;
        assert_eq!(
            aead_aes_gcm_open(&key, &nonce, &aad, &sealed),
            Err(NcError::VerificationFailed)
        );
        sealed[i] ^= 4;
    }
    let mut sealed = aead_chacha20_poly1305_seal(&key, &nonce, &aad, &pt).unwrap();
    for i in 0..8 * sealed.len() {
        sealed[i / 8] ^= 1 << (i % 8);
        assert_eq!(
            aead_chacha20_poly1305_open(&key, &nonce, &aad, &sealed),
            Err(NcError::VerificationFailed)
        );
        sealed[i / 8] ^= 1 << (i % 8);
    }
    for i in 0..aad.len() {
        aad[i] ^= 1;
        let mut d = sealed[..45].to_vec();
        assert!(
            aead_chacha20_poly1305_decrypt_in_place(&key, &nonce, &aad, &mut d, &sealed[45..])
                .is_err()
        );
        assert!(d.iter().all(|&b| b == 0));
        aad[i] ^= 1;
    }
    assert_eq!(
        aead_chacha20_poly1305_open(&key, &nonce, &aad, &sealed).unwrap(),
        pt
    );
    // key wrap: every bit of a wrapped key
    for kl in [16usize, 24, 32] {
        let mut c = aead_aes_kw_wrap(&key[..kl], &pt[..40]).unwrap();
        for i in 0..8 * c.len() {
            c[i / 8] ^= 1 << (i % 8);
            assert_eq!(
                aead_aes_kw_unwrap(&key[..kl], &c),
                Err(NcError::VerificationFailed)
            );
            c[i / 8] ^= 1 << (i % 8);
        }
        assert!(aead_aes_kwp_unwrap(&key[..kl], &c).is_err()); // KW is not KWP
        for n in [1usize, 9, 17] {
            let mut c = aead_aes_kwp_wrap(&key[..kl], &pt[..n]).unwrap();
            for i in 0..8 * c.len() {
                c[i / 8] ^= 1 << (i % 8);
                assert_eq!(
                    aead_aes_kwp_unwrap(&key[..kl], &c),
                    Err(NcError::VerificationFailed)
                );
                c[i / 8] ^= 1 << (i % 8);
            }
            if c.len() >= 24 {
                assert!(aead_aes_kw_unwrap(&key[..kl], &c).is_err());
            }
        }
    }
}

#[test]
fn parameter_checks() {
    let (k, n, buf) = ([0u8; 32], [0u8; 12], [0u8; 64]);
    let mut o = [0u8; 16];
    let mut t = [0u8; 16];
    let e = Err(NcError::InvalidLength);
    for kl in [0usize, 1, 15, 17, 23, 25, 31] {
        assert_eq!(
            aead_aes_gcm_encrypt(&k[..kl], &n, &[], &buf[..16], &mut o, &mut t),
            e
        );
        assert_eq!(
            aead_aes_gcm_decrypt(&k[..kl], &n, &[], &buf[..16], &mut o, &t),
            e
        );
        assert!(aead_aes_kw_wrap(&k[..kl], &buf[..16]).is_err());
        assert!(aead_aes_kw_unwrap(&k[..kl], &buf[..24]).is_err());
        assert!(aead_aes_kwp_wrap(&k[..kl], &buf[..16]).is_err());
        assert!(aead_aes_kwp_unwrap(&k[..kl], &buf[..24]).is_err());
        assert_eq!(
            aead_chacha20_poly1305_encrypt(&k[..kl], &n, &[], &buf[..16], &mut o, &mut t),
            e
        );
        assert!(aead_chacha20_xor(&k[..kl], &n, 0, &mut o).is_err());
        assert!(aead_poly1305(&k[..kl], &buf).is_err());
    }
    for tl in [0usize, 1, 4, 8, 11, 17, 32] {
        let mut tag = vec![0u8; tl];
        assert_eq!(
            aead_aes_gcm_encrypt(&k, &n, &[], &buf[..16], &mut o, &mut tag),
            e
        );
        assert_eq!(
            aead_aes_gcm_decrypt(&k, &n, &[], &buf[..16], &mut o, &tag),
            e
        );
        if tl != 16 {
            assert_eq!(
                aead_chacha20_poly1305_encrypt(&k, &n, &[], &buf[..16], &mut o, &mut tag),
                e
            );
            assert_eq!(
                aead_chacha20_poly1305_decrypt(&k, &n, &[], &buf[..16], &mut o, &tag),
                e
            );
        }
    }
    for nl in [0usize, 8, 11, 13, 16, 24] {
        let nonce = vec![0u8; nl];
        assert_eq!(
            aead_aes_gcm_encrypt(&k, &nonce, &[], &buf[..16], &mut o, &mut t),
            e
        );
        assert_eq!(
            aead_aes_gcm_decrypt(&k, &nonce, &[], &buf[..16], &mut o, &t),
            e
        );
        assert!(aead_aes_gcm_seal(&k, &nonce, &[], &buf).is_err());
        assert!(aead_aes_gcm_open(&k, &nonce, &[], &buf).is_err());
        assert_eq!(
            aead_chacha20_poly1305_encrypt(&k, &nonce, &[], &buf[..16], &mut o, &mut t),
            e
        );
        assert!(aead_chacha20_poly1305_seal(&k, &nonce, &[], &buf).is_err());
        assert!(aead_chacha20_poly1305_open(&k, &nonce, &[], &buf).is_err());
        assert!(aead_chacha20_xor(&k, &nonce, 0, &mut o).is_err());
    }
    assert_eq!(
        aead_aes_gcm_encrypt_iv(&k, &[], &[], &buf[..16], &mut o, &mut t),
        e
    ); // empty IV
    assert_eq!(
        aead_aes_gcm_encrypt(&k, &n, &[], &buf[..15], &mut o, &mut t),
        e
    ); // ct.len() != pt.len()
    assert_eq!(
        aead_aes_gcm_open(&k, &n, &[], &buf[..15]),
        Err(NcError::InvalidLength)
    );
    assert_eq!(
        aead_chacha20_poly1305_open(&k, &n, &[], &buf[..15]),
        Err(NcError::InvalidLength)
    );
    // empty message
    aead_aes_gcm_encrypt(&k, &n, &[], &[], &mut [], &mut t).unwrap();
    aead_aes_gcm_decrypt(&k, &n, &[], &[], &mut [], &t).unwrap();
    aead_chacha20_poly1305_encrypt(&k, &n, &[], &[], &mut [], &mut t).unwrap();
    aead_chacha20_poly1305_decrypt(&k, &n, &[], &[], &mut [], &t).unwrap();
    // ChaCha20 block counter must not wrap
    let mut d = [0u8; 65];
    aead_chacha20_xor(&k, &n, u32::MAX, &mut d[..64]).unwrap();
    assert!(aead_chacha20_xor(&k, &n, u32::MAX, &mut d).is_err());
    // key wrap lengths
    for l in [0usize, 8, 17, 20] {
        assert!(aead_aes_kw_wrap(&k, &buf[..l]).is_err());
    }
    for l in [0usize, 8, 16, 25] {
        assert!(aead_aes_kw_unwrap(&k, &buf[..l]).is_err());
    }
    assert!(aead_aes_kwp_wrap(&k, &[]).is_err());
    for l in [0usize, 8, 17] {
        assert!(aead_aes_kwp_unwrap(&k, &buf[..l]).is_err());
    }
}

#[test]
fn nonce_generators() {
    let fixed = [0xDE, 0xAD, 0xBE, 0xEF];
    let mut g = aead_noncegen_init_deterministic(&fixed);
    for i in 0..300u64 {
        let n = aead_noncegen_next(&mut g).unwrap();
        assert_eq!(n[..4], fixed);
        assert_eq!(n[4..], i.to_be_bytes());
    }
    g.count = 0x0102_0304_0506_0708;
    assert_eq!(g.next().unwrap()[4..], [1, 2, 3, 4, 5, 6, 7, 8]);
    g.count = NONCE_MAX_DETERMINISTIC - 1;
    assert_eq!(
        g.next().unwrap()[4..],
        [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe]
    );
    assert_eq!(g.next(), Err(NcError::InvalidInput));
    assert_eq!(g.next(), Err(NcError::InvalidInput));
    assert_eq!(g.count, NONCE_MAX_DETERMINISTIC);

    let mut g = aead_noncegen_init_random();
    assert_ne!(g.next().unwrap(), g.next().unwrap());
    assert_eq!(g.count, 2);
    g.count = NONCE_MAX_RANDOM - 1;
    g.next().unwrap();
    assert_eq!(g.next(), Err(NcError::InvalidInput));
    assert_eq!(g.count, NONCE_MAX_RANDOM);

    // RNG hook: the bytes come from randombytes; a failure is passed on and not counted
    let mut calls = 0u8;
    set_randombytes_try_hook(Some(Box::new(move |buf: &mut [u8]| {
        calls += 1;
        if calls == 2 {
            return Err(NcError::Rng);
        }
        buf.iter_mut()
            .enumerate()
            .for_each(|(i, b)| *b = 0x40 + calls + i as u8);
        Ok(())
    })));
    let mut g = NonceGen::init_random();
    let n = g.next().unwrap();
    assert_eq!((n[0], n[11], g.count), (0x41, 0x4C, 1));
    assert_eq!(g.next(), Err(NcError::Rng));
    assert_eq!(g.count, 1);
    g.next().unwrap();
    assert_eq!(g.count, 2);
    set_randombytes_try_hook(Some(Box::new(|_: &mut [u8]| Err(NcError::Rng))));
    assert_eq!(aead_random_nonce(), Err(NcError::Rng));
    set_randombytes_try_hook(None);
    assert_ne!(aead_random_nonce().unwrap(), aead_random_nonce().unwrap());
}
