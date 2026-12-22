//! nc_ascon against the external conformance suites in `tests/kat/ascon/` (README.md there),
//! mirroring `external_suites` of `tests/test_ascon.c`:
//!
//! - `wycheproof_ascon_sp800_232_aead128_test.txt` (Project Wycheproof, converted by
//!   `tools/wycheproof/convert_hpke_ascon.py`): all 252 tests (valid: encrypt gives ct || tag and
//!   decrypt gives msg; invalid: decrypt must fail).
//! - `acvp_ascon_{aead128,hash256,xof128,cxof128}.txt` (NIST ACVP sample vector sets, converted by
//!   `tools/acvp/convert_xwing_ascon.py`): every test whose bit lengths are all multiples of 8 runs
//!   (AEAD128 through the `_ex` functions, the nonce-masking groups with the 32-byte key
//!   K || secondKey and the tag truncated to tagLen). The others are counted as not applicable:
//!   ACVP gives their lengths in bits, and this interface takes byte strings. run + not
//!   applicable must equal the number of tests of the file.

use std::rc::Rc;

use nc_ascon::*;
use nc_common::hex;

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
        "{}/../../tests/kat/ascon/{}",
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

fn hx(t: &Test, k: &str) -> Vec<u8> {
    hex::decode(
        get(&t.f, k).unwrap_or_else(|| panic!("tcId {}: no {k}", get(&t.f, "tcId").unwrap())),
    )
}

fn num(t: &Test, k: &str) -> usize {
    get(&t.f, k)
        .unwrap_or_else(|| panic!("no {k}"))
        .parse()
        .unwrap()
}

#[test]
fn wycheproof_aead128() {
    let name = "wycheproof_ascon_sp800_232_aead128_test.txt";
    let (file, tests) = records(name);
    assert_eq!(get(&file, "numberOfTests"), Some("252"));
    for t in &tests {
        let id = format!("{name} tcId {}", get(&t.f, "tcId").unwrap());
        let (k, iv, aad, msg, ct, tag) = (
            hx(t, "key"),
            hx(t, "iv"),
            hx(t, "aad"),
            hx(t, "msg"),
            hx(t, "ct"),
            hx(t, "tag"),
        );
        let mut c = ct.clone();
        c.extend_from_slice(&tag);
        match get(&t.f, "result") {
            Some("valid") => {
                assert_eq!(
                    ascon_aead128_decrypt(&c, &aad, &iv, &k).ok(),
                    Some(msg.clone()),
                    "{id}: decrypt"
                );
                assert_eq!(
                    ascon_aead128_encrypt(&msg, &aad, &iv, &k).ok(),
                    Some(c),
                    "{id}: encrypt"
                );
            }
            Some("invalid") => assert!(
                ascon_aead128_decrypt(&c, &aad, &iv, &k).is_err(),
                "{id}: invalid ciphertext accepted"
            ),
            other => panic!("{id}: result {other:?}"),
        }
    }
    assert_eq!(tests.len(), 252);
    println!("Wycheproof {name}: 252 tests run, 0 not applicable");
}

/// kind: 0 AEAD128, 1 Hash256, 2 XOF128, 3 CXOF128. Returns (run, not applicable).
fn acvp_file(name: &str, kind: u8, expected: usize) -> (usize, usize) {
    let (file, tests) = records(name);
    assert_eq!(
        get(&file, "numberOfTests").and_then(|v| v.parse().ok()),
        Some(expected),
        "{name}"
    );
    let (mut run, mut na) = (0, 0);
    for t in &tests {
        let id = format!("{name} tcId {}", get(&t.f, "tcId").unwrap());
        if let Some(b) = get(&t.f, "bits") {
            // lengths in bits that are not whole bytes: not applicable to a byte interface
            assert_eq!(b, "not byte-aligned", "{id}");
            na += 1;
            continue;
        }
        if kind == 0 {
            let masked = get(&t.group, "supportsNonceMasking") == Some("true");
            let decrypt = get(&t.group, "direction") == Some("decrypt");
            let mut key = hx(t, "key");
            if masked {
                key.extend_from_slice(&hx(t, "secondKey"));
            }
            let (nonce, ad, pt, ct, tag) = (
                hx(t, "nonce"),
                hx(t, "ad"),
                hx(t, "pt"),
                hx(t, "ct"),
                hx(t, "tag"),
            );
            let taglen = num(t, "tagLen") / 8;
            assert_eq!(tag.len(), taglen, "{id}: tagLen");
            let mut c = ct.clone();
            c.extend_from_slice(&tag);
            if !decrypt || get(&t.f, "testPassed") == Some("true") {
                assert_eq!(
                    ascon_aead128_encrypt_ex(&pt, &ad, &nonce, &key, taglen).ok(),
                    Some(c.clone()),
                    "{id}: encrypt"
                );
                assert_eq!(
                    ascon_aead128_decrypt_ex(&c, &ad, &nonce, &key, taglen).ok(),
                    Some(pt),
                    "{id}: decrypt"
                );
            } else {
                assert_eq!(get(&t.f, "testPassed"), Some("false"), "{id}: testPassed");
                assert!(
                    ascon_aead128_decrypt_ex(&c, &ad, &nonce, &key, taglen).is_err(),
                    "{id}: invalid ciphertext accepted"
                );
            }
        } else {
            let (msg, md) = (hx(t, "msg"), hx(t, "md"));
            assert_eq!(num(t, "len"), 8 * msg.len(), "{id}: len");
            let got = match kind {
                1 => ascon_hash256(&msg).unwrap().to_vec(),
                2 => {
                    assert_eq!(num(t, "outLen"), 8 * md.len(), "{id}: outLen");
                    let mut out = vec![0u8; md.len()];
                    ascon_xof128(&mut out, &msg).unwrap();
                    out
                }
                _ => {
                    assert_eq!(num(t, "outLen"), 8 * md.len(), "{id}: outLen");
                    let cs = hx(t, "cs");
                    assert_eq!(num(t, "csLen"), 8 * cs.len(), "{id}: csLen");
                    let mut out = vec![0u8; md.len()];
                    ascon_cxof128(&mut out, &msg, &cs).unwrap();
                    out
                }
            };
            assert_eq!(got, md, "{id}: digest");
        }
        run += 1;
    }
    assert_eq!(run + na, expected, "{name}: run + not applicable");
    println!(
        "ACVP {name}: {run} tests run, {na} not applicable (bit lengths that are not whole bytes)"
    );
    (run, na)
}

#[test]
fn acvp_aead128() {
    assert_eq!(acvp_file("acvp_ascon_aead128.txt", 0, 240), (1, 239));
}

#[test]
fn acvp_hash256() {
    assert_eq!(acvp_file("acvp_ascon_hash256.txt", 1, 60), (12, 48));
}

#[test]
fn acvp_xof128() {
    assert_eq!(acvp_file("acvp_ascon_xof128.txt", 2, 60), (3, 57));
}

#[test]
fn acvp_cxof128() {
    assert_eq!(acvp_file("acvp_ascon_cxof128.txt", 3, 60), (1, 59));
}
