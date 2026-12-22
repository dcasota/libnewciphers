//! nc_kdf tests, mirroring `tests/test_kdf.c`; vector files in `tests/kat/kdf/`:
//! RFC 4231 (HMAC-SHA-2), NIST CAVP HMAC.rsp, RFC 5869 appendix A (SHA-256 cases), Project
//! Wycheproof HMAC (nine hashes) and HKDF (three hashes) files with valid and invalid cases;
//! plus incremental/one-shot agreement, tampering, limits, zero lengths and state checks.

use nc_common::hex;
use nc_hash::{hash_digest, HashId};
use nc_kdf::*;

const IDS: [HashId; 9] = [
    HashId::Sha224,
    HashId::Sha256,
    HashId::Sha384,
    HashId::Sha512,
    HashId::Sha512_256,
    HashId::Sha3_224,
    HashId::Sha3_256,
    HashId::Sha3_384,
    HashId::Sha3_512,
];

fn read(name: &str) -> String {
    let path = format!(
        "{}/../../tests/kat/kdf/{}",
        env!("CARGO_MANIFEST_DIR"),
        name
    );
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot open {path}: {e}"))
}

/// "Name = value" lines of a CAVP-style file; "[L=32]" comes back as ("L", "32").
fn fields(name: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in read(name).lines() {
        let mut s = line.trim();
        if s.is_empty() || s.starts_with('#') {
            continue;
        }
        if s.starts_with('[') {
            s = s.trim_start_matches('[').trim_end_matches(']');
        }
        if let Some((k, v)) = s.split_once('=') {
            out.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    out
}

/// Lines `"name": value,` of a pretty-printed Wycheproof JSON file (value without quotes and
/// trailing comma). Lines of another shape are skipped. The workspace has no JSON crate; the
/// number of tests found is checked against "numberOfTests" of the file.
fn json_fields(name: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in read(name).lines() {
        let s = line.trim();
        let Some(s) = s.strip_prefix('"') else {
            continue;
        };
        let Some((k, v)) = s.split_once("\": ") else {
            continue;
        };
        let v = v.trim_end_matches(',').trim();
        let v = if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
            &v[1..v.len() - 1]
        } else {
            v
        };
        out.push((k.to_string(), v.to_string()));
    }
    out
}

fn taglen_ok(id: HashId, tl: usize) -> bool {
    let d = id.digest_len();
    tl >= (d / 2).min(16) && tl <= d
}

fn hmac_inc(id: HashId, key: &[u8], msg: &[u8], step: usize) -> Vec<u8> {
    let mut h = Hmac::new(id, key).unwrap();
    let mut off = 0;
    while off < msg.len() {
        let n = (1 + (off * 7 + step) % 67).min(msg.len() - off);
        h.update(&msg[off..off + n]).unwrap();
        off += n;
    }
    h.finalize().unwrap()
}

/// Checks one valid (key, msg, tag) triple in every way the API offers.
fn check_valid_mac(id: HashId, key: &[u8], msg: &[u8], tag: &[u8], n: usize, what: &str) {
    let tl = tag.len();
    assert!(tl > 0 && tl <= id.digest_len(), "{what}: tag length");
    assert_eq!(
        &kdf_hmac(id, key, msg).unwrap()[..tl],
        tag,
        "{what}: one-shot"
    );
    let mut buf = [0u8; KDF_HMAC_MAX_BYTES];
    assert_eq!(
        kdf_hmac_into(id, &mut buf, key, msg).unwrap(),
        id.digest_len()
    );
    assert_eq!(&buf[..tl], tag, "{what}: into");
    assert_eq!(&hmac_inc(id, key, msg, n)[..tl], tag, "{what}: incremental");
    if taglen_ok(id, tl) {
        assert_eq!(kdf_hmac_verify(id, tag, key, msg), Ok(()), "{what}: verify");
        let mut h = Hmac::new(id, key).unwrap();
        h.update(msg).unwrap();
        assert_eq!(h.finalize_verify(tag), Ok(()), "{what}: finalize_verify");
        let mut bad = tag.to_vec();
        bad[n % tl] ^= 1 << (n % 8);
        assert_eq!(
            kdf_hmac_verify(id, &bad, key, msg),
            Err(NcError::VerificationFailed),
            "{what}: tampered"
        );
    } else {
        assert_eq!(
            kdf_hmac_verify(id, tag, key, msg),
            Err(NcError::InvalidLength),
            "{what}: refused length"
        );
    }
}

fn run_hmac_rsp(name: &str, expect: usize) {
    let mut id = None;
    let (mut klen, mut tlen) = (0usize, 0usize);
    let (mut key, mut msg) = (Vec::new(), Vec::new());
    let mut n = 0;
    for (k, v) in fields(name) {
        match k.as_str() {
            "L" => {
                id = Some(match v.as_str() {
                    "28" => HashId::Sha224,
                    "32" => HashId::Sha256,
                    "48" => HashId::Sha384,
                    "64" => HashId::Sha512,
                    other => panic!("{name}: unexpected L = {other}"),
                })
            }
            "Klen" => klen = v.parse().unwrap(),
            "Tlen" => tlen = v.parse().unwrap(),
            "Key" => key = hex::decode(&v),
            "Msg" => msg = hex::decode(&v),
            "Mac" => {
                n += 1;
                let mac = hex::decode(&v);
                assert_eq!(
                    (key.len(), mac.len()),
                    (klen, tlen),
                    "{name} vector {n}: lengths"
                );
                check_valid_mac(
                    id.expect("section header"),
                    &key,
                    &msg,
                    &mac,
                    n,
                    &format!("{name} vector {n}"),
                );
            }
            _ => {}
        }
    }
    assert_eq!(n, expect, "{name}: number of vectors");
}

#[test]
fn rfc4231() {
    run_hmac_rsp("rfc4231.rsp", 28);
}

#[test]
fn cavp_hmac() {
    run_hmac_rsp("HMAC.rsp", 1275);
}

#[test]
fn rfc5869() {
    let (mut ikm, mut salt, mut info, mut prk) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let mut l = 0usize;
    let mut n = 0;
    for (k, v) in fields("rfc5869.rsp") {
        match k.as_str() {
            "Hash" => assert_eq!(v, "SHA-256"),
            "IKM" => ikm = hex::decode(&v),
            "salt" => salt = hex::decode(&v),
            "info" => info = hex::decode(&v),
            "L" => l = v.parse().unwrap(),
            "PRK" => prk = hex::decode(&v),
            "OKM" => {
                n += 1;
                let okm = hex::decode(&v);
                assert_eq!(okm.len(), l);
                assert_eq!(
                    kdf_hkdf_extract(HashId::Sha256, &salt, &ikm).unwrap(),
                    prk,
                    "case {n}: PRK"
                );
                assert_eq!(
                    kdf_hkdf_expand(HashId::Sha256, l, &prk, &info).unwrap(),
                    okm,
                    "case {n}: expand"
                );
                assert_eq!(
                    kdf_hkdf(HashId::Sha256, l, &salt, &ikm, &info).unwrap(),
                    okm,
                    "case {n}: hkdf"
                );
            }
            _ => {}
        }
    }
    assert_eq!(n, 3);
}

fn run_wycheproof_hmac(name: &str, id: HashId, alg: &str) -> (usize, usize) {
    let (mut key, mut msg, mut tag) = (Vec::new(), Vec::new(), Vec::new());
    let (mut tagsize, mut total, mut n, mut valid, mut invalid) =
        (0usize, usize::MAX, 0usize, 0usize, 0usize);
    let mut alg_ok = false;
    for (k, v) in json_fields(name) {
        match k.as_str() {
            "algorithm" => alg_ok = v == alg,
            "numberOfTests" => total = v.parse().unwrap(),
            "tagSize" => tagsize = v.parse::<usize>().unwrap() / 8,
            "key" => key = hex::decode(&v),
            "msg" => msg = hex::decode(&v),
            "tag" => tag = hex::decode(&v),
            "result" => {
                n += 1;
                match v.as_str() {
                    "valid" => {
                        valid += 1;
                        assert_eq!(tag.len(), tagsize, "{name} test {n}");
                        assert!(
                            taglen_ok(id, tag.len()),
                            "{name} test {n}: tag length not accepted"
                        );
                        check_valid_mac(id, &key, &msg, &tag, n, &format!("{name} test {n}"));
                    }
                    "invalid" => {
                        invalid += 1;
                        assert!(
                            kdf_hmac_verify(id, &tag, &key, &msg).is_err(),
                            "{name} test {n}: accepted"
                        );
                        let mut h = Hmac::new(id, &key).unwrap();
                        h.update(&msg).unwrap();
                        assert!(
                            h.finalize_verify(&tag).is_err(),
                            "{name} test {n}: accepted (incremental)"
                        );
                    }
                    other => panic!("{name} test {n}: unexpected result {other}"),
                }
            }
            _ => {}
        }
    }
    assert!(alg_ok, "{name}: algorithm is not {alg}");
    assert_eq!(n, total, "{name}: number of tests");
    (valid, invalid)
}

#[test]
fn wycheproof_hmac() {
    assert_eq!(
        run_wycheproof_hmac("hmac_sha224_test.json", HashId::Sha224, "HMACSHA224"),
        (66, 106)
    );
    assert_eq!(
        run_wycheproof_hmac("hmac_sha256_test.json", HashId::Sha256, "HMACSHA256"),
        (66, 108)
    );
    assert_eq!(
        run_wycheproof_hmac("hmac_sha384_test.json", HashId::Sha384, "HMACSHA384"),
        (66, 108)
    );
    assert_eq!(
        run_wycheproof_hmac("hmac_sha512_test.json", HashId::Sha512, "HMACSHA512"),
        (66, 108)
    );
    assert_eq!(
        run_wycheproof_hmac(
            "hmac_sha512_256_test.json",
            HashId::Sha512_256,
            "HMACSHA512/256"
        ),
        (66, 109)
    );
    assert_eq!(
        run_wycheproof_hmac("hmac_sha3_224_test.json", HashId::Sha3_224, "HMACSHA3-224"),
        (66, 106)
    );
    assert_eq!(
        run_wycheproof_hmac("hmac_sha3_256_test.json", HashId::Sha3_256, "HMACSHA3-256"),
        (66, 108)
    );
    assert_eq!(
        run_wycheproof_hmac("hmac_sha3_384_test.json", HashId::Sha3_384, "HMACSHA3-384"),
        (66, 108)
    );
    assert_eq!(
        run_wycheproof_hmac("hmac_sha3_512_test.json", HashId::Sha3_512, "HMACSHA3-512"),
        (66, 108)
    );
}

fn run_wycheproof_hkdf(name: &str, id: HashId, alg: &str) -> (usize, usize) {
    let (mut ikm, mut salt, mut info, mut okm) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let (mut size, mut total, mut n, mut valid, mut invalid) =
        (0usize, usize::MAX, 0usize, 0usize, 0usize);
    let mut alg_ok = false;
    for (k, v) in json_fields(name) {
        match k.as_str() {
            "algorithm" => alg_ok = v == alg,
            "numberOfTests" => total = v.parse().unwrap(),
            "ikm" => ikm = hex::decode(&v),
            "salt" => salt = hex::decode(&v),
            "info" => info = hex::decode(&v),
            "size" => size = v.parse().unwrap(),
            "okm" => okm = hex::decode(&v),
            "result" => {
                n += 1;
                match v.as_str() {
                    "valid" => {
                        valid += 1;
                        assert_eq!(okm.len(), size, "{name} test {n}");
                        assert_eq!(
                            kdf_hkdf(id, size, &salt, &ikm, &info).unwrap(),
                            okm,
                            "{name} test {n}: hkdf"
                        );
                        let prk = kdf_hkdf_extract(id, &salt, &ikm).unwrap();
                        assert_eq!(
                            kdf_hkdf_expand(id, size, &prk, &info).unwrap(),
                            okm,
                            "{name} test {n}: two steps"
                        );
                    }
                    "invalid" => {
                        invalid += 1;
                        assert_eq!(
                            kdf_hkdf(id, size, &salt, &ikm, &info),
                            Err(NcError::InvalidLength),
                            "{name} test {n}"
                        );
                        let mut buf = vec![0xA5u8; size];
                        assert!(kdf_hkdf_into(id, &mut buf, &salt, &ikm, &info).is_err());
                        assert!(
                            buf.iter().all(|&b| b == 0xA5),
                            "{name} test {n}: output written"
                        );
                    }
                    other => panic!("{name} test {n}: unexpected result {other}"),
                }
            }
            _ => {}
        }
    }
    assert!(alg_ok, "{name}: algorithm is not {alg}");
    assert_eq!(n, total, "{name}: number of tests");
    (valid, invalid)
}

#[test]
fn wycheproof_hkdf() {
    assert_eq!(
        run_wycheproof_hkdf("hkdf_sha256_test.json", HashId::Sha256, "HKDF-SHA-256"),
        (83, 3)
    );
    assert_eq!(
        run_wycheproof_hkdf("hkdf_sha384_test.json", HashId::Sha384, "HKDF-SHA-384"),
        (80, 3)
    );
    assert_eq!(
        run_wycheproof_hkdf("hkdf_sha512_test.json", HashId::Sha512, "HKDF-SHA-512"),
        (80, 3)
    );
}

#[test]
fn hmac_properties() {
    let key: Vec<u8> = (0..600usize).map(|i| (i * 29 + 1) as u8).collect();
    let msg: Vec<u8> = (0..600usize).map(|i| (i * 13 + 7) as u8).collect();
    for id in IDS {
        let (l, b) = (id.digest_len(), id.block_len());
        // key and message lengths around the block length; incremental equals one-shot
        for kl in [0, 1, b - 2, b - 1, b, b + 1, 2 * b - 1, 2 * b, 2 * b + 1] {
            for ml in [0, 1, b - 2, b - 1, b, b + 1, 2 * b, 2 * b + 2] {
                let t = kdf_hmac(id, &key[..kl], &msg[..ml]).unwrap();
                assert_eq!(t.len(), l);
                for s in [1, 32, 63] {
                    assert_eq!(
                        hmac_inc(id, &key[..kl], &msg[..ml], s),
                        t,
                        "{id:?} kl {kl} ml {ml}"
                    );
                }
                assert_eq!(kdf_hmac_verify(id, &t, &key[..kl], &msg[..ml]), Ok(()));
            }
        }
        // a key longer than the block equals the key H(key); a short key equals its zero padding
        let hk = hash_digest(id, &key[..b + 5]).unwrap();
        assert_eq!(
            kdf_hmac(id, &key[..b + 5], &msg[..77]).unwrap(),
            kdf_hmac(id, &hk, &msg[..77]).unwrap()
        );
        let mut padded = key[..20].to_vec();
        padded.resize(b, 0);
        assert_eq!(
            kdf_hmac(id, &key[..20], &msg[..77]).unwrap(),
            kdf_hmac(id, &padded, &msg[..77]).unwrap()
        );
        assert_eq!(
            kdf_hmac(id, &[], &msg[..10]).unwrap(),
            kdf_hmac(id, &vec![0u8; b], &msg[..10]).unwrap()
        );

        // tamper: every bit of the tag, every byte of key and message
        let (k, m) = (&key[..40], &msg[..150]);
        let t = kdf_hmac(id, k, m).unwrap();
        for i in 0..8 * l {
            let mut bad = t.clone();
            bad[i / 8] ^= 1 << (i % 8);
            assert_eq!(
                kdf_hmac_verify(id, &bad, k, m),
                Err(NcError::VerificationFailed)
            );
        }
        for i in 0..k.len() {
            let mut k2 = k.to_vec();
            k2[i] ^= 0x80;
            assert!(kdf_hmac_verify(id, &t, &k2, m).is_err());
        }
        for i in 0..m.len() {
            let mut m2 = m.to_vec();
            m2[i] ^= 0x01;
            assert!(kdf_hmac_verify(id, &t, k, &m2).is_err());
        }
        assert!(kdf_hmac_verify(id, &t, &k[..39], m).is_err());
        assert!(kdf_hmac_verify(id, &t, k, &m[..149]).is_err());
        // every tag length: accepted from min(L/2, 16) to L, refused otherwise
        let mut long = t.clone();
        long.extend_from_slice(&[0, 0]);
        for i in 0..=l + 2 {
            let should = taglen_ok(id, i);
            let r = kdf_hmac_verify(id, &long[..i], k, m);
            assert_eq!(
                r,
                if should {
                    Ok(())
                } else {
                    Err(NcError::InvalidLength)
                },
                "{id:?} taglen {i}"
            );
            let mut h = Hmac::new(id, k).unwrap();
            h.update(m).unwrap();
            assert_eq!(h.finalize_verify(&long[..i]).is_ok(), should);
            assert_eq!(
                h.update(m),
                Err(NcError::InvalidInput),
                "state must be gone"
            );
            if should {
                let mut bad = t[..i].to_vec();
                bad[i - 1] ^= 0x40;
                assert_eq!(
                    kdf_hmac_verify(id, &bad, k, m),
                    Err(NcError::VerificationFailed)
                );
            }
        }
        // clone: one keyed state, two messages
        let mut c = Hmac::new(id, k).unwrap();
        assert_eq!(c.id(), id);
        c.update(&m[..50]).unwrap();
        let mut d = c.clone();
        c.update(&m[50..]).unwrap();
        assert_eq!(c.finalize().unwrap(), t);
        assert_eq!(d.finalize().unwrap(), kdf_hmac(id, k, &m[..50]).unwrap());
        // used-up and cleared states
        assert_eq!(c.update(m), Err(NcError::InvalidInput));
        assert!(c.finalize().is_err() && c.finalize_verify(&t).is_err());
        let mut e = Hmac::new(id, k).unwrap();
        e.clear();
        assert!(e.update(m).is_err() && e.finalize().is_err());
        let mut f = Hmac::new(id, k).unwrap();
        assert_eq!(
            f.finalize_into(&mut vec![0u8; l - 1]),
            Err(NcError::InvalidLength)
        );
        assert!(f.finalize().is_err());
    }
}

#[test]
fn hkdf_properties() {
    let key: Vec<u8> = (0..300usize).map(|i| (i * 5 + 3) as u8).collect();
    let salt: Vec<u8> = (0..300usize).map(|i| (i * 3 + 1) as u8).collect();
    let info: Vec<u8> = (0..300usize).map(|i| (i + 9) as u8).collect();
    for id in IDS {
        let l = id.digest_len();
        let max = KDF_HKDF_MAX_BLOCKS * l;
        // extract is HMAC(salt, ikm); no salt == HashLen zero bytes
        let prk = kdf_hkdf_extract(id, &salt[..20], &key[..50]).unwrap();
        assert_eq!(prk, kdf_hmac(id, &salt[..20], &key[..50]).unwrap());
        assert_eq!(
            kdf_hkdf_extract(id, &[], &key[..50]).unwrap(),
            kdf_hkdf_extract(id, &vec![0u8; l], &key[..50]).unwrap()
        );
        assert_eq!(
            kdf_hkdf_extract(id, &salt[..20], &[]).unwrap(),
            kdf_hmac(id, &salt[..20], &[]).unwrap()
        );
        // expand: T1 = HMAC(PRK, info | 1), T2 = HMAC(PRK, T1 | info | 2)
        let o = kdf_hkdf_expand(id, 2 * l, &prk, &info[..10]).unwrap();
        let t1 = kdf_hmac(id, &prk, &[&info[..10], &[1u8][..]].concat()).unwrap();
        let t2 = kdf_hmac(id, &prk, &[&t1[..], &info[..10], &[2u8][..]].concat()).unwrap();
        assert_eq!(o, [t1, t2].concat());
        // every length is a prefix of the maximal output; the maximum works, one more does not
        let full = kdf_hkdf_expand(id, max, &prk, &info[..30]).unwrap();
        for n in 0..=3 * l + 1 {
            assert_eq!(
                kdf_hkdf_expand(id, n, &prk, &info[..30]).unwrap(),
                full[..n]
            );
        }
        assert_eq!(
            kdf_hkdf_expand(id, max - 1, &prk, &info[..30]).unwrap(),
            full[..max - 1]
        );
        assert_eq!(
            kdf_hkdf_expand(id, max + 1, &prk, &info[..30]),
            Err(NcError::InvalidLength)
        );
        assert_eq!(
            kdf_hkdf(id, max + 1, &salt[..20], &key[..50], &info[..30]),
            Err(NcError::InvalidLength)
        );
        let mut buf = vec![0xEEu8; max + 1];
        assert_eq!(
            kdf_hkdf_expand_into(id, &mut buf, &prk, &info[..30]),
            Err(NcError::InvalidLength)
        );
        assert!(buf.iter().all(|&b| b == 0xEE));
        assert_eq!(
            kdf_hkdf_expand(id, usize::MAX, &prk, &info),
            Err(NcError::InvalidLength)
        );
        // zero-length output; PRK shorter than HashLen refused, longer allowed
        assert_eq!(
            kdf_hkdf_expand(id, 0, &prk, &info).unwrap(),
            Vec::<u8>::new()
        );
        assert_eq!(
            kdf_hkdf(id, 0, &salt, &key, &info).unwrap(),
            Vec::<u8>::new()
        );
        assert_eq!(
            kdf_hkdf_expand(id, 10, &prk[..l - 1], &info),
            Err(NcError::InvalidLength)
        );
        assert!(kdf_hkdf_expand(id, 10, &key[..l + 9], &info).is_ok());
        // hkdf == extract + expand; every input matters
        let o1 = kdf_hkdf(id, 200, &salt[..20], &key[..50], &info[..30]).unwrap();
        assert_eq!(o1, kdf_hkdf_expand(id, 200, &prk, &info[..30]).unwrap());
        assert_ne!(
            o1,
            kdf_hkdf(id, 200, &salt[..20], &key[..50], &info[..29]).unwrap()
        );
        assert_ne!(
            o1,
            kdf_hkdf(id, 200, &salt[..19], &key[..50], &info[..30]).unwrap()
        );
        assert_ne!(
            o1,
            kdf_hkdf(id, 200, &salt[..20], &key[..49], &info[..30]).unwrap()
        );
        assert!(kdf_hkdf(id, 16, &[], &[], &[]).is_ok());
        let mut small = vec![0u8; l - 1];
        assert_eq!(
            kdf_hkdf_extract_into(id, &mut small, &salt, &key),
            Err(NcError::InvalidLength)
        );
    }
}

#[test]
fn xof_identifiers_are_refused() {
    for id in [HashId::Shake128, HashId::Shake256] {
        let mut buf = [0u8; 64];
        assert_eq!(kdf_hmac(id, b"k", b"m"), Err(NcError::Unsupported));
        assert_eq!(
            kdf_hmac_into(id, &mut buf, b"k", b"m"),
            Err(NcError::Unsupported)
        );
        assert_eq!(
            kdf_hmac_verify(id, &buf[..32], b"k", b"m"),
            Err(NcError::Unsupported)
        );
        assert!(matches!(Hmac::new(id, b"k"), Err(NcError::Unsupported)));
        assert_eq!(kdf_hkdf_extract(id, b"s", b"k"), Err(NcError::Unsupported));
        assert_eq!(
            kdf_hkdf_expand(id, 16, &buf, b"i"),
            Err(NcError::Unsupported)
        );
        assert_eq!(
            kdf_hkdf(id, 16, b"s", b"k", b"i"),
            Err(NcError::Unsupported)
        );
        assert_eq!(
            kdf_hkdf_into(id, &mut buf, b"s", b"k", b"i"),
            Err(NcError::Unsupported)
        );
    }
}
