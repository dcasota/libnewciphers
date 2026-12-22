//! nc_keys tests, mirroring `tests/test_keys.c`. Vectors in `tests/kat/keys/` (see the README
//! there): example keys of RFC 9935, RFC 9881, RFC 9909 and RFC 8410, interoperability samples
//! written by OpenSSL 3.5, and self-made malformed inputs; the manifests rfc.txt, openssl.txt
//! and negative.txt say what each file is and what must happen.
//!
//! The scheme-dependent import checks run with `--features mlkem,mldsa,slhdsa`.

use nc_keys::{der, pem, Alg, Form, Kind, NcError, PrivateKey, SkFormat, ALGS};

/// A public and a private key, or the error of the scheme's import check.
type KeyPair = Result<(Vec<u8>, Vec<u8>), NcError>;

const FORMAT: NcError = NcError::InvalidInput;

fn kat(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../../tests/kat/keys/{}",
        env!("CARGO_MANIFEST_DIR"),
        name
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("cannot open {path}: {e}"))
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as u32
    }
    fn below(&mut self, n: usize) -> usize {
        self.next() as usize % n
    }
}

#[test]
fn alg_table() {
    assert_eq!(ALGS.len(), 122);
    let mut n_oid = 0;
    for (i, a) in ALGS.iter().enumerate() {
        assert_eq!(a.alg.info().alg, a.alg);
        assert_eq!(Alg::from_id(a.alg.id()), Some(a.alg));
        assert_eq!(Alg::from_name(a.name), Some(a.alg));
        assert!(a.pk_len > 0 && a.sk_len > 0);
        if i > 0 {
            assert!(ALGS[i - 1].alg.id() < a.alg.id());
        }
        assert!(ALGS[..i].iter().all(|b| b.name != a.name));
        if let Some(oid) = a.oid {
            n_oid += 1;
            assert!(a.std_name.is_some() && a.oid_text.is_some() && a.sk_format != SkFormat::None);
            der::check_oid(oid).unwrap();
            assert_eq!(Alg::from_oid(oid), Some(a.alg));
            assert_eq!(Alg::from_name(a.std_name.unwrap()), Some(a.alg));
            // the dotted text and the DER octets say the same
            let parts: Vec<u64> = a
                .oid_text
                .unwrap()
                .split('.')
                .map(|x| x.parse().unwrap())
                .collect();
            let mut enc = vec![(parts[0] * 40 + parts[1]) as u8];
            for &p in &parts[2..] {
                let mut t = vec![(p & 0x7f) as u8];
                let mut p = p >> 7;
                while p > 0 {
                    t.push(0x80 | (p & 0x7f) as u8);
                    p >>= 7;
                }
                t.reverse();
                enc.extend(t);
            }
            assert_eq!(enc, oid, "{}", a.name);
        } else {
            // no standard encoding: nothing may be invented
            assert!(
                a.std_name.is_none()
                    && a.oid_text.is_none()
                    && a.sk_format == SkFormat::None
                    && a.seed_len == 0
            );
            assert_eq!(
                nc_keys::spki_encode(a.alg, &vec![0u8; a.pk_len]).unwrap_err(),
                NcError::Unsupported
            );
        }
    }
    assert_eq!(n_oid, 19);
    // values typed in from the RFC texts, independent of the generated table
    assert_eq!(
        Alg::from_oid(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02]),
        Some(Alg::Mlkem768)
    );
    assert_eq!(
        Alg::from_oid(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13]),
        Some(Alg::Mldsa87)
    );
    assert_eq!(
        Alg::from_oid(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x1f]),
        Some(Alg::SlhdsaShake256f)
    );
    assert_eq!(Alg::from_oid(&[0x2b, 0x65, 0x6e]), Some(Alg::X25519));
    assert_eq!(Alg::from_oid(&[]), None);
    assert_eq!(Alg::from_oid(&[0x2b, 0x65]), None);
    let a = Alg::Mlkem768.info();
    assert_eq!(
        (a.pk_len, a.sk_len, a.seed_len, a.kind),
        (1184, 2400, 64, Kind::Kem)
    );
    assert_eq!(
        (a.oid_text, a.std_name),
        (Some("2.16.840.1.101.3.4.4.2"), Some("ML-KEM-768"))
    );
    let a = Alg::Mldsa44.info();
    assert_eq!(
        (a.pk_len, a.sk_len, a.seed_len, a.oid_text),
        (1312, 2560, 32, Some("2.16.840.1.101.3.4.3.17"))
    );
    let a = Alg::SlhdsaSha2128s.info();
    assert_eq!(
        (a.pk_len, a.sk_len, a.seed_len, a.oid_text),
        (32, 64, 0, Some("2.16.840.1.101.3.4.3.20"))
    );
    let a = Alg::X25519.info();
    assert_eq!(
        (a.pk_len, a.sk_len, a.kind, a.oid_text),
        (32, 32, Kind::Dh, Some("1.3.101.110"))
    );
    assert_eq!(
        (
            Alg::Mlkem512.id(),
            Alg::Mldsa44.id(),
            Alg::SlhdsaSha2128s.id(),
            Alg::X25519.id(),
            Alg::Hqc1.id()
        ),
        (0x0101, 0x0201, 0x0301, 0x0401, 0x1001)
    );
    assert_eq!(Alg::from_name("hqc_1"), Some(Alg::Hqc1));
    assert_eq!(
        Alg::from_name("SLH-DSA-SHAKE-192f"),
        Some(Alg::SlhdsaShake192f)
    );
    assert_eq!(Alg::from_name("ml-kem-768"), None);
    assert_eq!(Alg::from_id(0), None);
    assert_eq!(Alg::from_id(0x7777), None);
}

#[test]
fn der_units() {
    let lens: [(usize, &[u8]); 10] = [
        (0, &[4, 0]),
        (1, &[4, 1]),
        (127, &[4, 0x7f]),
        (128, &[4, 0x81, 0x80]),
        (255, &[4, 0x81, 0xff]),
        (256, &[4, 0x82, 1, 0]),
        (65535, &[4, 0x82, 0xff, 0xff]),
        (65536, &[4, 0x83, 1, 0, 0]),
        (0xff_ffff, &[4, 0x83, 0xff, 0xff, 0xff]),
        (0x100_0000, &[4, 0x84, 1, 0, 0, 0]),
    ];
    for (n, hdr) in lens {
        let mut v = Vec::new();
        der::put_header(&mut v, der::OCTET_STRING, n).unwrap();
        assert_eq!(v, hdr);
        assert_eq!(der::tlv_len(n), Some(hdr.len() + n));
        assert_eq!(der::Reader::new(&v).read().is_ok(), n == 0);
    }
    if usize::BITS > 32 {
        assert_eq!(der::tlv_len(0x1_0000_0000u64 as usize), None);
    }
    assert!(der::put_header(&mut Vec::new(), 0x1f, 0).is_err());
    let two = [0x02, 0x01, 0x05, 0x05, 0x00];
    let mut r = der::Reader::new(&two);
    assert_eq!(r.expect(der::NULL).unwrap_err(), FORMAT);
    assert_eq!(r.pos(), 0);
    assert_eq!(r.expect(der::INTEGER).unwrap(), &[5]);
    assert_eq!(r.read().unwrap(), (der::NULL, &[][..]));
    assert!(r.at_end());
    assert!(r.read().is_err());
    assert!(der::Reader::new(&two[..1]).read().is_err());
    assert_eq!(der::get_uint(&[0]), Ok(0));
    assert_eq!(der::get_uint(&[0x7f]), Ok(127));
    assert_eq!(der::get_uint(&[0, 0x80]), Ok(128));
    assert_eq!(der::get_uint(&[0x7f, 0xff, 0xff, 0xff]), Ok(0x7fff_ffff));
    for bad in [&[0u8, 0x7f][..], &[0x80], &[1, 0, 0, 0, 0], &[]] {
        assert!(der::get_uint(bad).is_err());
    }
    assert!(
        der::check_oid(&[0x2b, 0x65, 0x6e]).is_ok()
            && der::check_oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d]).is_ok()
    );
    for bad in [&[0x2bu8, 0x80, 0x01][..], &[0x2b, 0x86], &[]] {
        assert!(der::check_oid(bad).is_err());
    }
    assert_eq!(der::get_bits(&[0]), Ok((&[][..], 0)));
    assert_eq!(der::get_bits(&[0, 0xff]), Ok((&[0xff][..], 0)));
    assert_eq!(der::get_bits(&[3, 0xf8]), Ok((&[0xf8][..], 3)));
    for bad in [&[3u8, 0xfc][..], &[8, 0], &[1], &[]] {
        assert!(der::get_bits(bad).is_err());
    }
    assert!(der::check_tree(&[
        0x30, 0x0b, 0x02, 0x01, 0x05, 0x01, 0x01, 0xff, 0x31, 0x03, 0x0c, 0x01, 0x41
    ])
    .is_ok());
    assert!(der::check_tree(&[]).is_ok());
    assert!(der::check_tree(&[0xa3, 0x02, 0x05, 0x00]).is_ok());
    assert!(der::check_tree(&[0x87, 0x02, 0xff, 0xff]).is_ok());
    for bad in [
        &[0x10u8, 0x00][..],
        &[0x22, 0x03, 0x02, 0x01, 0x00],
        &[0x01, 0x01, 0x01],
        &[0x00, 0x00],
        &[0x05, 0x01, 0x00],
        &[0x30, 0x03, 0x04, 0x02, 0x00, 0x00],
        &[0x24, 0x03, 0x04, 0x01, 0x00],
    ] {
        assert!(der::check_tree(bad).is_err(), "{bad:02x?}");
    }
    for d in 1..=30usize {
        let mut deep = Vec::new();
        for i in 0..d {
            deep.extend_from_slice(&[0x30, (2 * (d - 1 - i)) as u8]);
        }
        assert_eq!(
            der::check_tree(&deep).is_ok(),
            d <= der::MAX_DEPTH,
            "depth {d}"
        );
    }
}

/// Plain table encoder, only as an independent reference for public test data.
fn ref_b64(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let v = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        out.push(T[(v >> 18) as usize] as char);
        out.push(T[(v >> 12 & 63) as usize] as char);
        out.push(if c.len() > 1 {
            T[(v >> 6 & 63) as usize] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            T[(v & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[test]
fn pem_units() {
    // RFC 4648 section 10 test vectors
    for (plain, b64) in [
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ] {
        let text = pem::encode("X", plain.as_bytes()).unwrap();
        assert_eq!(
            text,
            format!("-----BEGIN X-----\n{b64}\n-----END X-----\n").as_bytes()
        );
        assert_eq!(pem::decode("X", &text).unwrap(), plain.as_bytes());
    }
    for n in 1..=400usize {
        let mut data: Vec<u8> = (0..n).map(|i| (i * 37 + n * 11 + (i >> 3)) as u8).collect();
        if n == 256 {
            data = (0..=255u8).collect();
        }
        let text = pem::encode(pem::PRIVATE, &data).unwrap();
        assert_eq!(Some(text.len()), pem::encoded_len(pem::PRIVATE, n));
        let b64 = ref_b64(&data);
        let mut want = String::from("-----BEGIN PRIVATE KEY-----\n");
        for line in b64.as_bytes().chunks(64) {
            want.push_str(std::str::from_utf8(line).unwrap());
            want.push('\n');
        }
        want.push_str("-----END PRIVATE KEY-----\n");
        assert_eq!(text, want.as_bytes());
        assert_eq!(pem::decode(pem::PRIVATE, &text).unwrap(), data);
        assert_eq!(
            pem::decode(pem::PRIVATE, &text[..text.len() - 2]).unwrap_err(),
            FORMAT
        );
        assert_eq!(pem::decode(pem::PUBLIC, &text).unwrap_err(), FORMAT);
    }
    // all 256 octet values as base64 "characters": exactly the 64 of the alphabet are accepted
    let t = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut accepted = 0;
    for c in 0..=255u8 {
        if c == b'=' {
            continue; // "AAA=" is valid: padding
        }
        let mut text = b"-----BEGIN X-----\nAAA?\n-----END X-----\n".to_vec();
        text[21] = c;
        if let Ok(out) = pem::decode("X", &text) {
            accepted += 1;
            assert_eq!(out, [0, 0, t.iter().position(|&x| x == c).unwrap() as u8]);
        }
    }
    assert_eq!(accepted, 64);
    for bad in ["", "A-", " A", "A  B", "A\nB", &"A".repeat(65)] {
        assert!(
            pem::encoded_len(bad, 1).is_none()
                && pem::encode(bad, &[1]).is_err()
                && pem::decode(bad, b"x").is_err()
        );
    }
    assert!(pem::encoded_len("A-B C", 1).is_some());
    assert!(pem::encode("X", &[]).is_err());
    assert_eq!(pem::decode("X", b"").unwrap_err(), FORMAT);
}

struct Vector {
    file: String,
    kind: String,
    alg: String,
    form: String,
    expect: String,
    pair: String,
}

fn manifest(name: &str) -> Vec<Vector> {
    let text = String::from_utf8(kat(name)).unwrap();
    let mut out = Vec::new();
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        assert!(f.len() >= 6, "{line}");
        out.push(Vector {
            file: f[0].into(),
            kind: f[1].into(),
            alg: f[2].into(),
            form: f[3].into(),
            expect: f[4].into(),
            pair: f[5].into(),
        });
    }
    assert!(out.len() >= 30, "{name}");
    out
}

fn form_of(s: &str) -> Form {
    match s {
        "seed" => Form::Seed,
        "expanded" => Form::Expanded,
        "both" => Form::Both,
        _ => Form::Raw,
    }
}

#[allow(unused_variables)]
fn import(k: &PrivateKey<'_>) -> Option<KeyPair> {
    let fam = k.alg.id() >> 8;
    #[cfg(feature = "mlkem")]
    if fam == 1 {
        return Some(nc_keys::check::mlkem_import(k).map(|(p, s)| (p, s.to_vec())));
    }
    #[cfg(feature = "mldsa")]
    if fam == 2 {
        return Some(nc_keys::check::mldsa_import(k).map(|(p, s)| (p, s.to_vec())));
    }
    #[cfg(feature = "slhdsa")]
    if fam == 3 {
        return Some(nc_keys::check::slhdsa_import(k).map(|(p, s)| (p, s.to_vec())));
    }
    None
}

#[test]
fn vector_files() {
    let (mut n, mut n_import) = (0, 0);
    for m in ["rfc.txt", "openssl.txt", "negative.txt"] {
        for v in manifest(m) {
            n += 1;
            let f = &v.file;
            let text = kat(f);
            let is_pub = v.kind == "pub";
            let label = if is_pub { pem::PUBLIC } else { pem::PRIVATE };
            let der_r = pem::decode(label, &text);
            if v.expect == "pem" {
                assert_eq!(der_r.unwrap_err(), FORMAT, "{f}");
                continue;
            }
            let der = der_r.unwrap_or_else(|e| panic!("{f}: {e}"));
            let strict = !(f.starts_with("rfc8410/")
                || f.starts_with("variant/")
                || f.starts_with("negative/"));
            let err = if is_pub {
                nc_keys::spki_decode(&der).err()
            } else {
                nc_keys::pkcs8_decode(&der).err()
            };
            match v.expect.as_str() {
                "format" => {
                    assert_eq!(err, Some(FORMAT), "{f}");
                    continue;
                }
                "length" => {
                    assert_eq!(err, Some(NcError::InvalidLength), "{f}");
                    continue;
                }
                "unsupported" => {
                    assert_eq!(err, Some(NcError::Unsupported), "{f}");
                    if is_pub {
                        assert!(!nc_keys::spki_parse(&der).unwrap().key.is_empty(), "{f}");
                    } else {
                        assert!(
                            !nc_keys::pkcs8_parse(&der).unwrap().private_key.is_empty(),
                            "{f}"
                        );
                    }
                    continue;
                }
                _ => assert_eq!(err, None, "{f}"),
            }
            let want = Alg::from_name(&v.alg).unwrap_or_else(|| panic!("{f}: algorithm {}", v.alg));
            if strict {
                let ours = pem::encode(label, &der).unwrap();
                let theirs: Vec<u8> = text.iter().copied().filter(|&c| c != b'\r').collect();
                assert_eq!(ours, theirs, "{f}: PEM text");
            }
            if is_pub {
                let (alg, pk) = nc_keys::spki_decode(&der).unwrap();
                assert_eq!((alg, pk.len()), (want, want.info().pk_len), "{f}");
                assert_eq!(nc_keys::spki_encode(alg, pk).unwrap(), der, "{f}");
                continue;
            }
            let k = nc_keys::pkcs8_decode(&der).unwrap();
            assert_eq!((k.alg, k.form), (want, form_of(&v.form)), "{f}");
            assert_eq!(
                nc_keys::pkcs8_encode(&k).unwrap().as_bytes(),
                &der[..],
                "{f}"
            );
            let Some(r) = import(&k) else { continue };
            n_import += 1;
            if v.expect == "mismatch" {
                assert_eq!(r.unwrap_err(), NcError::VerificationFailed, "{f}");
                continue;
            }
            let (pk, sk) = r.unwrap_or_else(|e| panic!("{f}: import: {e}"));
            if let Some(key) = k.key {
                assert_eq!(sk, key, "{f}");
            }
            if v.pair != "-" {
                let pder = pem::decode(pem::PUBLIC, &kat(&v.pair)).unwrap();
                let (palg, ppk) = nc_keys::spki_decode(&pder).unwrap();
                assert_eq!(palg, k.alg);
                assert_eq!(pk, ppk, "{f}: derived public key");
                let mut k2 = k;
                k2.public = Some(ppk);
                assert!(import(&k2).unwrap().is_ok(), "{f}");
                let mut wrong = ppk.to_vec();
                *wrong.last_mut().unwrap() ^= 1;
                k2.public = Some(&wrong);
                assert_eq!(
                    import(&k2).unwrap().unwrap_err(),
                    NcError::VerificationFailed,
                    "{f}"
                );
            }
        }
    }
    assert_eq!(n, 172);
    println!("{n} vector files, {n_import} private keys run through a scheme import check");
    #[cfg(all(feature = "mlkem", feature = "mldsa", feature = "slhdsa"))]
    assert_eq!(n_import, 57);
}

fn fill(n: usize, seed: usize) -> Vec<u8> {
    (0..n)
        .map(|i| (seed + i * 131 + (i >> 8) * 7) as u8)
        .collect()
}

#[test]
fn round_trips() {
    for a in ALGS.iter() {
        let (pubk, key, seed) = (fill(a.pk_len, 1), fill(a.sk_len, 2), fill(a.seed_len, 3));
        if a.oid.is_none() {
            let k = PrivateKey {
                alg: a.alg,
                form: Form::Raw,
                seed: None,
                key: Some(&key),
                public: None,
                has_attributes: false,
            };
            assert_eq!(nc_keys::pkcs8_encode(&k).unwrap_err(), NcError::Unsupported);
            continue;
        }
        let der = nc_keys::spki_encode(a.alg, &pubk).unwrap();
        assert_eq!(nc_keys::spki_decode(&der).unwrap(), (a.alg, &pubk[..]));
        assert_eq!(
            nc_keys::spki_encode(a.alg, &pubk[1..]).unwrap_err(),
            NcError::InvalidLength
        );
        assert_eq!(
            pem::decode(pem::PUBLIC, &pem::encode(pem::PUBLIC, &der).unwrap()).unwrap(),
            der
        );
        for form in [Form::Seed, Form::Expanded, Form::Both, Form::Raw] {
            let valid = (a.sk_format == SkFormat::SeedChoice) != (form == Form::Raw);
            for with_pub in [false, true] {
                let mut k = PrivateKey {
                    alg: a.alg,
                    form,
                    seed: matches!(form, Form::Seed | Form::Both).then_some(&seed[..]),
                    key: (form != Form::Seed).then_some(&key[..]),
                    public: with_pub.then_some(&pubk[..]),
                    has_attributes: false,
                };
                if !valid {
                    assert!(nc_keys::pkcs8_encode(&k).is_err());
                    continue;
                }
                let der = nc_keys::pkcs8_encode(&k).unwrap();
                der::check_tree(&der).unwrap();
                let d = nc_keys::pkcs8_decode(&der).unwrap();
                assert_eq!(
                    (d.alg, d.form, d.seed, d.key, d.public, d.has_attributes),
                    (k.alg, k.form, k.seed, k.key, k.public, false)
                );
                assert_eq!(
                    nc_keys::pkcs8_encode(&d).unwrap().as_bytes(),
                    der.as_bytes()
                );
                let text = nc_keys::Secret::new(pem::encode(pem::PRIVATE, &der).unwrap());
                assert_eq!(pem::decode(pem::PRIVATE, &text).unwrap(), der.as_bytes());
                // wrong lengths and inconsistent descriptions
                if let Some(s) = k.seed {
                    let mut k2 = k;
                    k2.seed = Some(&s[1..]);
                    assert_eq!(
                        nc_keys::pkcs8_encode(&k2).unwrap_err(),
                        NcError::InvalidLength
                    );
                }
                if let Some(s) = k.key {
                    let mut k2 = k;
                    k2.key = Some(&s[1..]);
                    assert_eq!(
                        nc_keys::pkcs8_encode(&k2).unwrap_err(),
                        NcError::InvalidLength
                    );
                }
                if with_pub {
                    let mut k2 = k;
                    k2.public = Some(&pubk[1..]);
                    assert_eq!(
                        nc_keys::pkcs8_encode(&k2).unwrap_err(),
                        NcError::InvalidLength
                    );
                }
                k.has_attributes = true;
                assert_eq!(
                    nc_keys::pkcs8_encode(&k).unwrap_err(),
                    NcError::InvalidInput
                );
                k.has_attributes = false;
                if form == Form::Seed {
                    k.key = Some(&key);
                } else if form != Form::Both {
                    k.seed = Some(&seed);
                } else {
                    k.seed = None;
                }
                assert_eq!(
                    nc_keys::pkcs8_encode(&k).unwrap_err(),
                    NcError::InvalidInput
                );
            }
        }
    }
    assert_eq!(nc_keys::pkcs8_decode(&[]).err(), Some(FORMAT));
    assert_eq!(nc_keys::spki_decode(&[]).err(), Some(FORMAT));
}

/// RFC 5958 section 2: the version is v2 (1) if publicKey is present, otherwise v1 (0). The
/// decoder enforces both directions. This is deliberately stricter than OpenSSL, which reads a
/// version-1 structure without publicKey (LIMITATIONS.md, src/keys/README.md). Do not relax
/// one of these checks without that decision being changed.
#[test]
fn pkcs8_version_strict() {
    let mut done = 0;
    for a in ALGS.iter().filter(|a| a.oid.is_some()) {
        let (pubk, key, seed) = (fill(a.pk_len, 1), fill(a.sk_len, 2), fill(a.seed_len, 3));
        let choice = a.sk_format == SkFormat::SeedChoice;
        for with_pub in [false, true] {
            let k = PrivateKey {
                alg: a.alg,
                form: if choice { Form::Seed } else { Form::Raw },
                seed: choice.then_some(&seed[..]),
                key: (!choice).then_some(&key[..]),
                public: with_pub.then_some(&pubk[..]),
                has_attributes: false,
            };
            let mut der = nc_keys::pkcs8_encode(&k).unwrap().as_bytes().to_vec();
            let v = if der[1] < 0x80 {
                2
            } else {
                2 + (der[1] & 0x7f) as usize
            } + 2; // SEQUENCE header, then 02 01 vv
            assert_eq!(der[v - 2..=v], [0x02, 0x01, with_pub as u8], "{}", a.name);
            let raw = nc_keys::pkcs8_parse(&der).unwrap();
            assert_eq!(
                (raw.version, raw.public_key.is_some()),
                (with_pub as u32, with_pub),
                "{}",
                a.name
            );
            assert!(nc_keys::pkcs8_decode(&der).is_ok(), "{}", a.name);
            der[v] ^= 1; // version 1 without publicKey; version 0 with publicKey
            assert_eq!(nc_keys::pkcs8_parse(&der).err(), Some(FORMAT), "{}", a.name);
            assert_eq!(
                nc_keys::pkcs8_decode(&der).err(),
                Some(FORMAT),
                "{}",
                a.name
            );
            done += 1;
        }
    }
    assert!(done >= 2 * 10);

    // the vector file, and the conversion the documentation describes: version 0, nothing else changed
    let mut der = pem::decode(pem::PRIVATE, &kat("negative/p8_v2_without_public.pem")).unwrap();
    assert_eq!(der[2..5], [0x02, 0x01, 0x01]);
    assert_eq!(nc_keys::pkcs8_parse(&der).err(), Some(FORMAT));
    assert_eq!(nc_keys::pkcs8_decode(&der).err(), Some(FORMAT));
    der[4] = 0;
    let d = nc_keys::pkcs8_decode(&der).unwrap();
    let mlkem_512 = ALGS.iter().find(|a| a.name == "mlkem_512").unwrap().alg;
    assert!(
        d.alg == mlkem_512
            && d.form == Form::Seed
            && d.seed.map(|s| s.len()) == Some(64)
            && d.public.is_none()
    );
}

#[test]
fn raw_container() {
    for (i, a) in ALGS.iter().enumerate() {
        for (is_private, len) in [(false, a.pk_len), (true, a.sk_len), (true, a.seed_len)] {
            if len == 0 {
                continue;
            }
            let key = fill(len, i);
            let out = nc_keys::raw_encode(a.alg, is_private, &key).unwrap();
            assert_eq!(out.len(), len + nc_keys::RAW_HEADERBYTES);
            assert_eq!(
                &out[..6],
                &[b'N', b'C', b'R', b'K', 1, if is_private { 2 } else { 1 }]
            );
            assert_eq!(
                nc_keys::raw_decode(&out).unwrap(),
                (a.alg, is_private, &key[..])
            );
            assert_eq!(
                nc_keys::raw_decode(&out[..out.len() - 1]).unwrap_err(),
                FORMAT
            );
            let mut bad = out.to_vec();
            bad[4] = 2;
            assert_eq!(nc_keys::raw_decode(&bad).unwrap_err(), FORMAT);
            bad[4] = 1;
            bad[5] = 3;
            assert_eq!(nc_keys::raw_decode(&bad).unwrap_err(), FORMAT);
            bad[5] = 1;
            bad[6] = 0x7f;
            assert_eq!(nc_keys::raw_decode(&bad).unwrap_err(), NcError::Unsupported);
            assert_eq!(
                nc_keys::raw_encode(a.alg, is_private, &key[1..]).unwrap_err(),
                NcError::InvalidLength
            );
        }
    }
    assert_eq!(
        nc_keys::raw_decode(b"NCRK\x01\x01\x04\x01\x00\x00\x00\x03\x01\x02\x03").unwrap_err(),
        NcError::InvalidLength
    );
    assert_eq!(
        nc_keys::raw_decode(b"NCRK\x01\x01\x04\x01\x00\x00\x00\x02\x01\x02\x03").unwrap_err(),
        FORMAT
    );
    assert_eq!(
        nc_keys::raw_decode(b"NCRK\x01\x01\x04\x01\x00\x00\x00").unwrap_err(),
        FORMAT
    );
    // the raw container under its own PEM labels
    let key = fill(32, 9);
    let raw = nc_keys::raw_encode(Alg::Hqc1, true, &key).unwrap();
    let text = pem::encode(pem::RAW_PRIVATE, &raw).unwrap();
    assert!(text.starts_with(b"-----BEGIN NEWCIPHERS RAW PRIVATE KEY-----\n"));
    assert_eq!(
        pem::decode(pem::RAW_PRIVATE, &text).unwrap(),
        raw.as_bytes()
    );
    assert!(pem::decode(pem::PRIVATE, &text).is_err());
}

/// Runs every decoder on `p`. Nothing may panic or hang; whatever is accepted must be
/// canonical: encoding the decoded key again gives the input back.
fn fuzz_one(p: &[u8], accepted: &mut u64) {
    let _ = der::check_tree(p);
    let raw = nc_keys::pkcs8_parse(p);
    if let Ok(k) = nc_keys::pkcs8_decode(p) {
        *accepted += 1;
        assert!(raw.is_ok());
        if !k.has_attributes {
            assert_eq!(nc_keys::pkcs8_encode(&k).unwrap().as_bytes(), p);
        }
    }
    let _ = nc_keys::spki_parse(p);
    if let Ok((alg, pk)) = nc_keys::spki_decode(p) {
        *accepted += 1;
        assert_eq!(nc_keys::spki_encode(alg, pk).unwrap(), p);
    }
    let _ = nc_keys::raw_decode(p);
}

fn fuzz_pem(p: &[u8], label: &str, accepted: &mut u64) {
    if let Ok(out) = pem::decode(label, p) {
        *accepted += 1;
        assert!(!out.is_empty());
        assert_eq!(
            pem::decode(label, &pem::encode(label, &out).unwrap()).unwrap(),
            out
        );
        fuzz_one(&out, accepted);
    }
}

#[test]
fn fuzz() {
    const VALS: [u8; 12] = [
        0x00, 0x01, 0x7f, 0x80, 0x81, 0x82, 0x84, 0xff, 0x30, 0x04, 0xa0, 0x1f,
    ];
    let seeds = [
        ("rfc9935/mlkem_512_seed.pem", pem::PRIVATE),
        ("rfc9935/mlkem_512_both.pem", pem::PRIVATE),
        ("rfc9935/mlkem_512_expanded.pem", pem::PRIVATE),
        ("rfc9881/mldsa_44_seed.pem", pem::PRIVATE),
        ("rfc9909/slhdsa_sha2_128s_priv.pem", pem::PRIVATE),
        ("rfc8410/ed25519_priv_attr_pub.pem", pem::PRIVATE),
        ("rfc9909/slhdsa_sha2_128s_pub.pem", pem::PUBLIC),
        ("rfc9935/mlkem_512_pub.pem", pem::PUBLIC),
        ("rfc8410/x25519_pub_from_cert.pem", pem::PUBLIC),
        ("negative/p8_public_short.pem", pem::PRIVATE),
    ];
    let mut rng = Rng(0x9e3779b97f4a7c15);
    let (mut n, mut ok) = (0u64, 0u64);
    for (file, label) in seeds {
        let text = kat(file);
        let der = pem::decode(label, &text).unwrap();
        let dlen = der.len();
        let lim = dlen.min(300);
        // every truncation, extensions, every structural octet with a set of values
        let mut i = 0;
        while i < dlen {
            fuzz_one(&der[..i], &mut ok);
            n += 1;
            i += if i < 300 || dlen - i < 40 { 1 } else { 97 };
        }
        for i in 1..=4usize {
            let mut d = der.clone();
            d.extend(std::iter::repeat_n((i * 0x55) as u8, i));
            fuzz_one(&d, &mut ok);
            n += 1;
        }
        for i in (0..dlen).filter(|&i| i < lim || i + 40 >= dlen) {
            for v in VALS.iter().copied().chain([der[i] ^ 1, der[i] ^ 0x20]) {
                let mut d = der.clone();
                d[i] = v;
                fuzz_one(&d, &mut ok);
                n += 1;
            }
        }
        // random multi-octet mutations, insertions, deletions
        for _ in 0..6000 {
            let mut d = der.clone();
            for _ in 0..1 + rng.below(3) {
                if d.len() < 2 {
                    break;
                }
                let bound = if rng.below(4) != 0 {
                    lim.min(48)
                } else {
                    d.len()
                };
                let pos = rng.below(bound) % d.len();
                match rng.below(4) {
                    0 => d[pos] = rng.next() as u8,
                    1 => d[pos] ^= 1 << rng.below(8),
                    2 => {
                        d.remove(pos);
                    }
                    _ => d.insert(pos, rng.next() as u8),
                }
            }
            fuzz_one(&d, &mut ok);
            n += 1;
        }
        // PEM text: truncations and character mutations
        let mut i = 0;
        while i < text.len() {
            fuzz_pem(&text[..i], label, &mut ok);
            n += 1;
            i += if text.len() < 400 { 1 } else { 13 };
        }
        for _ in 0..3000 {
            let mut t = text.clone();
            let pos = rng.below(t.len());
            match rng.below(5) {
                0 => t[pos] = rng.next() as u8,
                1 => t[pos] = b"=-\n\r \tA/+_*"[rng.below(11)],
                2 => {
                    t.remove(pos);
                }
                3 => t.insert(pos, b"=-\n A"[rng.below(5)]),
                _ => t[pos] ^= 1 << rng.below(8),
            }
            fuzz_pem(&t, label, &mut ok);
            n += 1;
        }
    }
    // random octets and random TLV soup
    for it in 0..30000 {
        let len = rng.below(64);
        let d: Vec<u8> = (0..len)
            .map(|_| {
                if it & 1 == 1 {
                    rng.next() as u8
                } else {
                    VALS[rng.below(12)]
                }
            })
            .collect();
        fuzz_one(&d, &mut ok);
        n += 1;
    }
    println!("fuzz: {n} inputs, {ok} accepted (each accepted input re-encodes to itself)");
    assert!(n > 50000 && ok > 1000);
}

#[cfg(feature = "mlkem")]
#[test]
fn mlkem_import_details() {
    use nc_keys::check::mlkem_import;
    let der = pem::decode(pem::PRIVATE, &kat("rfc9935/mlkem_768_expanded.pem")).unwrap();
    let k = nc_keys::pkcs8_decode(&der).unwrap();
    // the pairwise test of an expanded-only key draws randomness: failure is passed on
    nc_common::set_randombytes_try_hook(Some(Box::new(|_| Err(NcError::Rng))));
    assert_eq!(mlkem_import(&k).unwrap_err(), NcError::Rng);
    nc_common::set_randombytes_try_hook(None);
    let (_, sk) = mlkem_import(&k).unwrap();
    assert_eq!(sk.as_bytes(), k.key.unwrap());
    let mut k2 = k;
    k2.alg = Alg::Mldsa44;
    assert_eq!(mlkem_import(&k2).unwrap_err(), NcError::InvalidInput);
    k2.alg = Alg::Mlkem512;
    assert_eq!(mlkem_import(&k2).unwrap_err(), NcError::InvalidLength);
    k2 = k;
    k2.form = Form::Raw;
    assert_eq!(mlkem_import(&k2).unwrap_err(), NcError::InvalidInput);
    k2.form = Form::Both; // seed missing
    assert_eq!(mlkem_import(&k2).unwrap_err(), NcError::InvalidInput);
}
