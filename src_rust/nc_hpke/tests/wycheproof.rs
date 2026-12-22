//! nc_hpke against the twelve HPKE files of Project Wycheproof (`tests/kat/hpke/README.md`),
//! converted by `tools/wycheproof/convert_hpke_ascon.py`; mirrors `test_wycheproof` of
//! `tests/test_hpke.c`. Every test of every file runs; none is not applicable.
//!
//! - encap: SetupBaseS with the given ikmE must reproduce enc and ct (valid) or fail (invalid);
//!   skEm, where given, must be DeriveKeyPair(ikmE).
//! - decrypt: SetupBaseR + Open must return pt (valid) or fail (invalid); valid tests with ikmE
//!   are also encapsulated again; acceptable: either, but an Open that succeeds returns pt.
//! - sequence: one SetupBaseR, then every listed Open in order with its own result; the number
//!   of successful Opens must equal the listed sequence number.

use std::rc::Rc;

use nc_common::hex;
use nc_hpke::*;

type Kv = Vec<(String, String)>;

struct Test {
    group: Rc<Kv>,
    f: Kv,
}

fn get<'a>(kv: &'a Kv, k: &str) -> Option<&'a str> {
    kv.iter().find(|(a, _)| a == k).map(|(_, v)| v.as_str())
}

/// The record format of the converter: file fields, `group = n` and its fields, then tests from
/// `tcId = n` to `end`. Stops at the first malformed line.
fn records(name: &str) -> (Kv, Vec<Test>) {
    let path = format!(
        "{}/../../tests/kat/hpke/{}",
        env!("CARGO_MANIFEST_DIR"),
        name
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot open {path}: {e}"));
    let (mut file, mut tests) = (Kv::new(), Vec::new());
    let mut group: Option<Kv> = None;
    let mut shared: Option<Rc<Kv>> = None;
    let mut test: Option<Kv> = None;
    for (n, line) in text.split('\n').enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "end" {
            let f = test
                .take()
                .unwrap_or_else(|| panic!("{name} line {}: 'end' outside a test", n + 1));
            if shared.is_none() {
                shared = Some(Rc::new(group.take().unwrap()));
            }
            tests.push(Test {
                group: shared.clone().unwrap(),
                f,
            });
            continue;
        }
        let (k, v) = line
            .split_once(" =")
            .unwrap_or_else(|| panic!("{name} line {}: not 'key = value'", n + 1));
        let v = v.strip_prefix(' ').unwrap_or(v);
        let kv = (k.to_string(), v.to_string());
        if k == "group" {
            assert!(test.is_none(), "{name} line {}: group inside a test", n + 1);
            group = Some(vec![kv]);
            shared = None;
        } else if k == "tcId" {
            assert!(
                test.is_none() && (group.is_some() || shared.is_some()),
                "{name} line {}: unexpected tcId",
                n + 1
            );
            test = Some(vec![kv]);
        } else if let Some(t) = test.as_mut() {
            t.push(kv);
        } else if let Some(g) = group.as_mut() {
            g.push(kv);
        } else {
            assert!(
                shared.is_none(),
                "{name} line {}: field between groups",
                n + 1
            );
            file.push(kv);
        }
    }
    assert!(test.is_none(), "{name}: last test has no 'end'");
    (file, tests)
}

fn hx(t: &Test, k: &str) -> Option<Vec<u8>> {
    get(&t.f, k).map(hex::decode)
}

#[derive(PartialEq, Clone, Copy)]
enum Res3 {
    Valid,
    Invalid,
    Acceptable,
}

fn result(v: Option<&str>, id: &str) -> Res3 {
    match v {
        Some("valid") => Res3::Valid,
        Some("invalid") => Res3::Invalid,
        Some("acceptable") => Res3::Acceptable,
        other => panic!("{id}: unknown result {other:?}"),
    }
}

fn encap(
    su: &Suite,
    pk_r: &[u8],
    info: &[u8],
    ikm_e: &[u8],
    aad: &[u8],
    pt: &[u8],
) -> Option<(Vec<u8>, Vec<u8>)> {
    let (enc, mut c) =
        setup_sender_derand(su, MODE_BASE, pk_r, info, &[], &[], None, ikm_e).ok()?;
    let ct = c.seal(aad, pt).ok()?;
    Some((enc, ct))
}

fn run_test(t: &Test, name: &str, kind: u8) {
    let id = format!("{name} tcId {}", get(&t.f, "tcId").unwrap());
    let num = |k: &str| -> u16 {
        get(&t.group, k)
            .unwrap_or_else(|| panic!("{id}: no {k}"))
            .parse()
            .unwrap()
    };
    let su = Suite::new(num("kemId"), num("kdfId"), num("aeadId"));
    assert!(su.is_supported(), "{id}: suite not supported");
    let res = result(get(&t.f, "result"), &id);
    let e = Vec::new;
    let (sk_r, pk_r, ikm_e, sk_e) = (hx(t, "skRm"), hx(t, "pkRm"), hx(t, "ikmE"), hx(t, "skEm"));
    let (info, aad, enc, ct, pt) = (
        hx(t, "info").unwrap_or_else(e),
        hx(t, "aad").unwrap_or_else(e),
        hx(t, "enc").unwrap_or_else(e),
        hx(t, "ct").unwrap_or_else(e),
        hx(t, "pt").unwrap_or_else(e),
    );
    if let (Some(ikm), Some(ske)) = (&ikm_e, &sk_e) {
        let (_, sk) = derive_key_pair(su.kem, ikm)
            .unwrap_or_else(|err| panic!("{id}: DeriveKeyPair(ikmE): {err:?}"));
        assert_eq!(&sk, ske, "{id}: skEm is not DeriveKeyPair(ikmE)");
    }
    let pk_r = pk_r.unwrap_or_default();
    match kind {
        0 => {
            let ikm = ikm_e.unwrap_or_else(|| panic!("{id}: encap test without ikmE"));
            let got = encap(&su, &pk_r, &info, &ikm, &aad, &pt);
            match res {
                Res3::Valid => assert_eq!(
                    got,
                    Some((enc.clone(), ct.clone())),
                    "{id}: valid encapsulation"
                ),
                Res3::Invalid => assert!(got.is_none(), "{id}: invalid encapsulation key accepted"),
                Res3::Acceptable => {
                    if let (Some(g), false) = (&got, enc.is_empty()) {
                        assert_eq!(
                            g,
                            &(enc.clone(), ct.clone()),
                            "{id}: acceptable encapsulation differs"
                        );
                    }
                }
            }
            if let (Res3::Valid, Some(skr)) = (res, &sk_r) {
                assert_eq!(
                    open(&su, &enc, skr, &info, &aad, &ct).ok(),
                    Some(pt.clone()),
                    "{id}: open with skRm"
                );
            }
        }
        1 => {
            let sk_r = sk_r.unwrap_or_default();
            let got = setup_receiver(&su, MODE_BASE, &enc, &sk_r, &info, &[], &[], None)
                .and_then(|mut c| c.open(&aad, &ct));
            match res {
                Res3::Valid => assert_eq!(
                    got.as_ref().ok(),
                    Some(&pt),
                    "{id}: valid ciphertext: {:?}",
                    got.as_ref().err()
                ),
                Res3::Invalid => assert!(got.is_err(), "{id}: invalid ciphertext opened"),
                Res3::Acceptable => {
                    if let Ok(p) = &got {
                        assert_eq!(
                            p, &pt,
                            "{id}: acceptable ciphertext opened to a different pt"
                        );
                    }
                }
            }
            if res == Res3::Valid {
                assert_eq!(
                    public_from_private(su.kem, &sk_r).ok(),
                    Some(pk_r.clone()),
                    "{id}: pkRm is not pk(skRm)"
                );
                if let Some(ikm) = &ikm_e {
                    assert_eq!(
                        encap(&su, &pk_r, &info, ikm, &aad, &pt),
                        Some((enc.clone(), ct.clone())),
                        "{id}: ikmE does not reproduce enc and ct"
                    );
                }
            }
        }
        _ => {
            assert!(res == Res3::Valid, "{id}: sequence case that is not valid");
            let sk_r = sk_r.unwrap_or_default();
            let mut c = setup_receiver(&su, MODE_BASE, &enc, &sk_r, &info, &[], &[], None)
                .unwrap_or_else(|err| panic!("{id}: SetupBaseR: {err:?}"));
            if let Some(ikm) = &ikm_e {
                let (genc, _) =
                    setup_sender_derand(&su, MODE_BASE, &pk_r, &info, &[], &[], None, ikm).unwrap();
                assert_eq!(genc, enc, "{id}: ikmE does not give enc");
            }
            let mut opened = 0u64;
            let mut n = 0usize;
            let f = &t.f;
            for i in 0..f.len() {
                if f[i].0 != "decryption" {
                    continue;
                }
                assert!(
                    i + 4 < f.len()
                        && f[i + 1].0 == "dresult"
                        && f[i + 2].0 == "daad"
                        && f[i + 3].0 == "dct"
                        && f[i + 4].0 == "dpt",
                    "{id}: malformed decryption"
                );
                let seq: u64 = f[i].1.parse().unwrap();
                assert_eq!(
                    seq, opened,
                    "{id}: decryption at sequence number {seq} after {opened} opens"
                );
                assert_eq!(c.seq(), opened, "{id}: context sequence number");
                let dres = result(Some(&f[i + 1].1), &id);
                let (daad, dct, dpt) = (
                    hex::decode(&f[i + 2].1),
                    hex::decode(&f[i + 3].1),
                    hex::decode(&f[i + 4].1),
                );
                let got = c.open(&daad, &dct);
                if got.is_ok() {
                    opened += 1;
                }
                match dres {
                    Res3::Valid => assert_eq!(
                        got.as_ref().ok(),
                        Some(&dpt),
                        "{id}: valid message {seq} not opened"
                    ),
                    Res3::Invalid => assert!(got.is_err(), "{id}: invalid message {seq} opened"),
                    Res3::Acceptable => {
                        if let Ok(p) = &got {
                            assert_eq!(p, &dpt, "{id}: acceptable message {seq} differs");
                        }
                    }
                }
                n += 1;
            }
            assert!(n > 0, "{id}: no decryptions");
        }
    }
}

fn run_file(name: &str, kind: u8, expected: usize) {
    let (file, tests) = records(name);
    assert_eq!(
        get(&file, "numberOfTests").and_then(|v| v.parse().ok()),
        Some(expected),
        "{name}: numberOfTests"
    );
    for t in &tests {
        run_test(t, name, kind);
    }
    assert_eq!(tests.len(), expected, "{name}: tests run");
    println!(
        "Wycheproof {name}: {} tests run, 0 not applicable",
        tests.len()
    );
}

#[test]
fn wycheproof_hpke_x25519() {
    run_file("wycheproof_hpke_x25519_encap_test.txt", 0, 19);
    run_file("wycheproof_hpke_x25519_decrypt_test.txt", 1, 83);
    run_file("wycheproof_hpke_x25519_sequence_test.txt", 2, 14);
}

#[test]
fn wycheproof_hpke_mlkem512() {
    run_file("wycheproof_hpke_mlkem512_encap_test.txt", 0, 14);
    run_file("wycheproof_hpke_mlkem512_decrypt_test.txt", 1, 43);
    run_file("wycheproof_hpke_mlkem512_sequence_test.txt", 2, 7);
}

#[test]
fn wycheproof_hpke_mlkem768() {
    run_file("wycheproof_hpke_mlkem768_encap_test.txt", 0, 18);
    run_file("wycheproof_hpke_mlkem768_decrypt_test.txt", 1, 88);
    run_file("wycheproof_hpke_mlkem768_sequence_test.txt", 2, 7);
}

#[test]
fn wycheproof_hpke_mlkem1024() {
    run_file("wycheproof_hpke_mlkem1024_encap_test.txt", 0, 22);
    run_file("wycheproof_hpke_mlkem1024_decrypt_test.txt", 1, 45);
    run_file("wycheproof_hpke_mlkem1024_sequence_test.txt", 2, 7);
}
