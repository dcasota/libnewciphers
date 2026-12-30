//! nc_lms against the vectors of `tests/kat/lms` (README.md there), mirroring
//! `tests/test_lms.c`:
//! - `rfc8554_testcases.txt` (RFC 8554 Appendix F, 2 HSS signatures with L = 2) and
//!   `draft_fluhrer_lms_more_parm_sets_19.txt` (4 HSS signatures with L = 1: SHA-256/192,
//!   SHAKE256/192, SHAKE256/256, SHA-256/192 with h = 20): every signature valid under
//!   `hss_verify`, every LMS signature inside it valid under `verify`;
//! - the NIST ACVP files `acvp_lms_sigver*.txt` (16 tests, the expected result of each) and
//!   `acvp_lms_siggen*.txt` (62 signatures, all valid under the public key of their group),
//!   through `verify` and, with the 4-byte prefixes of L = 1, through `hss_verify`;
//! - negative tests derived from them: truncations, extensions, every typecode field set to
//!   other values, q = 2^h, LM-OTS types of another hash function, HSS levels and Nspk,
//!   flipped bits, and a deterministic mutation fuzzer.

use nc_common::hex;
use nc_lms::{hss_verify, verify, LMOTS_TYPES, LMS_TYPES};

type Kv = Vec<(String, String)>;

fn get<'a>(kv: &'a Kv, k: &str) -> Option<&'a str> {
    kv.iter().find(|(a, _)| a == k).map(|(_, v)| v.as_str())
}

/// The record format of tests/kat/lms/tools/convert_lms.py: file fields, then groups
/// (`group = n` and its fields), each with tests from `tcId = n` to `end`.
fn records(name: &str) -> (Kv, Vec<(Kv, Vec<Kv>)>) {
    let path = format!(
        "{}/../../tests/kat/lms/{}",
        env!("CARGO_MANIFEST_DIR"),
        name
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot open {path}: {e}"));
    let (mut file, mut groups): (Kv, Vec<(Kv, Vec<Kv>)>) = (Kv::new(), Vec::new());
    let mut test: Option<Kv> = None;
    for (n, line) in text.split('\n').enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "end" {
            let t = test
                .take()
                .unwrap_or_else(|| panic!("{name} line {}: 'end' outside a test", n + 1));
            groups.last_mut().unwrap().1.push(t);
            continue;
        }
        let (k, v) = line
            .split_once(" = ")
            .unwrap_or_else(|| panic!("{name} line {}: not 'key = value'", n + 1));
        let kv = (k.to_string(), v.to_string());
        if k == "group" {
            assert!(test.is_none(), "{name} line {}: group inside a test", n + 1);
            groups.push((vec![kv], Vec::new()));
        } else if k == "tcId" {
            assert!(
                test.is_none() && !groups.is_empty(),
                "{name} line {}: unexpected tcId",
                n + 1
            );
            test = Some(vec![kv]);
        } else if let Some(t) = test.as_mut() {
            t.push(kv);
        } else if let Some(g) = groups.last_mut() {
            g.0.push(kv);
        } else {
            file.push(kv);
        }
    }
    assert!(test.is_none(), "{name}: last test has no 'end'");
    (file, groups)
}

fn rd32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(b[off..off + 4].try_into().unwrap())
}

/// Offset of the LMS typecode in an LMS signature (from the public tables).
fn lms_type_off(sig: &[u8]) -> usize {
    let o = LMOTS_TYPES[(rd32(sig, 4) - 1) as usize];
    8 + o.2 * (o.4 + 1)
}

fn sig_len(sig: &[u8]) -> usize {
    let at = lms_type_off(sig);
    let l = LMS_TYPES[(rd32(sig, at) - 5) as usize];
    at + 4 + l.3 as usize * l.2
}

fn with32(b: &[u8], off: usize, v: u32) -> Vec<u8> {
    let mut o = b.to_vec();
    o[off..off + 4].copy_from_slice(&v.to_be_bytes());
    o
}

/// Derived invalid inputs of one valid LMS signature: every one must be rejected.
fn lms_negatives(what: &str, sig: &[u8], msg: &[u8], pk: &[u8]) -> usize {
    let mut n = 0;
    let mut no = |s: &[u8], m: &[u8], k: &[u8], why: String| {
        assert!(!verify(s, m, k), "{what}: {why}");
        n += 1;
    };
    let at = lms_type_off(sig);
    let (lt, ot, q) = (rd32(pk, 0), rd32(pk, 4), rd32(sig, 0));
    let h = LMS_TYPES[(lt - 5) as usize].3;
    for i in 0..sig.len() {
        no(&sig[..i], msg, pk, format!("cut to {i}"));
    }
    for i in 0..pk.len() {
        no(sig, msg, &pk[..i], format!("key cut to {i}"));
    }
    for extra in [1usize, 4, 32] {
        let mut s = sig.to_vec();
        s.resize(sig.len() + extra, 0);
        no(&s, msg, pk, format!("{extra} bytes after the signature"));
        let mut k = pk.to_vec();
        k.resize(pk.len() + extra, 0);
        no(sig, msg, &k, format!("{extra} bytes after the key"));
    }
    for v in (0u32..=30).chain([0x100, 0x10000, 0x7fff_ffff, 0x8000_0005, u32::MAX]) {
        if v != ot {
            no(
                &with32(sig, 4, v),
                msg,
                pk,
                format!("signature LM-OTS type {v}"),
            );
            no(sig, msg, &with32(pk, 4, v), format!("key LM-OTS type {v}"));
        }
        if v != lt {
            no(
                &with32(sig, at, v),
                msg,
                pk,
                format!("signature LMS type {v}"),
            );
            no(sig, msg, &with32(pk, 0, v), format!("key LMS type {v}"));
        }
    }
    let o = LMOTS_TYPES[(ot - 1) as usize];
    for t in LMOTS_TYPES {
        if t.0 != ot && t.2 == o.2 && t.3 == o.3 {
            no(
                &with32(sig, 4, t.0),
                msg,
                &with32(pk, 4, t.0),
                format!("LM-OTS type {} in both", t.0),
            );
        }
    }
    for v in [1u32 << h, (1u32 << h) + q, q ^ 1] {
        no(&with32(sig, 0, v), msg, pk, format!("q = {v}"));
    }
    let step = sig.len() / 40 + 1;
    for i in (0..sig.len()).step_by(step) {
        let mut s = sig.to_vec();
        s[i] ^= 1 << (i % 8);
        no(&s, msg, pk, format!("bit flipped in signature byte {i}"));
    }
    for i in (0..pk.len()).filter(|i| *i < 8 || i % 5 == 0) {
        let mut k = pk.to_vec();
        k[i] ^= 0x80;
        no(sig, msg, &k, format!("bit flipped in key byte {i}"));
    }
    if !msg.is_empty() {
        let mut m = msg.to_vec();
        *m.last_mut().unwrap() ^= 1;
        no(sig, &m, pk, "message changed".into());
        no(sig, &msg[..msg.len() - 1], pk, "message shortened".into());
    }
    assert!(verify(sig, msg, pk), "{what}: still valid");
    n
}

fn ietf(name: &str, count: usize) {
    let (file, groups) = records(name);
    assert_eq!(
        get(&file, "numberOfTests"),
        Some(count.to_string().as_str())
    );
    let (mut run, mut neg) = (0, 0);
    for (_, tests) in &groups {
        for t in tests {
            let id = format!("{name} tcId {}", get(t, "tcId").unwrap());
            let f = |k: &str| hex::decode(get(t, k).unwrap_or_else(|| panic!("{id}: no {k}")));
            let (pk, msg, sig) = (f("pk"), f("msg"), f("sig"));
            assert!(
                hss_verify(&sig, &msg, &pk),
                "{id}: valid HSS signature rejected"
            );
            let levels = rd32(&pk, 0);
            assert_eq!(rd32(&sig, 0), levels - 1, "{id}: Nspk");
            // HSS checks
            for i in (0..sig.len()).step_by(3) {
                assert!(!hss_verify(&sig[..i], &msg, &pk), "{id}: cut to {i}");
            }
            let mut long = sig.clone();
            long.push(0);
            assert!(
                !hss_verify(&long, &msg, &pk),
                "{id}: a byte after the signature"
            );
            for v in (0u32..=10).chain([u32::MAX]) {
                if v != levels {
                    assert!(
                        !hss_verify(&sig, &msg, &with32(&pk, 0, v)),
                        "{id}: levels {v}"
                    );
                    assert!(
                        !hss_verify(&with32(&sig, 0, v.wrapping_sub(1)), &msg, &pk),
                        "{id}: Nspk"
                    );
                }
            }
            for i in (3..sig.len()).step_by(sig.len() / 48 + 1) {
                let mut s = sig.clone();
                s[i] ^= 0x80 >> (i % 8);
                assert!(!hss_verify(&s, &msg, &pk), "{id}: bit flipped in byte {i}");
            }
            // the LMS signatures inside
            let (mut key, mut off) = (pk[4..].to_vec(), 4);
            for level in 0..levels {
                let n = sig_len(&sig[off..]);
                let lsig = sig[off..off + n].to_vec();
                off += n;
                let m = if level + 1 < levels {
                    let p = 24 + LMS_TYPES[(rd32(&sig, off) - 5) as usize].2;
                    let pubk = sig[off..off + p].to_vec();
                    off += p;
                    pubk
                } else {
                    msg.clone()
                };
                assert!(verify(&lsig, &m, &key), "{id}: level {level} as LMS");
                neg += lms_negatives(&format!("{id} level {level}"), &lsig, &m, &key);
                key = m;
            }
            assert_eq!(off, sig.len(), "{id}: the last level ends the signature");
            run += 1;
        }
    }
    assert_eq!(run, count);
    println!("{name}: {run} HSS signatures verified, {neg} derived invalid inputs rejected");
}

#[test]
fn rfc8554_appendix_f() {
    ietf("rfc8554_testcases.txt", 2);
}

#[test]
fn draft_more_parm_sets() {
    ietf("draft_fluhrer_lms_more_parm_sets_19.txt", 4);
}

fn acvp(name: &str, sigver: bool, count: usize) -> (usize, usize) {
    let (file, groups) = records(name);
    assert_eq!(
        get(&file, "numberOfTests"),
        Some(count.to_string().as_str())
    );
    let (mut run, mut valid) = (0, 0);
    for (g, tests) in &groups {
        let pk = hex::decode(get(g, "publicKey").unwrap());
        for t in tests {
            let id = format!(
                "{name} tcId {} ({})",
                get(t, "tcId").unwrap(),
                get(t, "reason").unwrap_or("sigGen")
            );
            let sig = hex::decode(get(t, "signature").unwrap());
            let msg = hex::decode(get(t, "message").unwrap());
            let want = if sigver {
                match get(t, "testPassed") {
                    Some("true") => true,
                    Some("false") => false,
                    other => panic!("{id}: testPassed {other:?}"),
                }
            } else {
                true
            };
            assert_eq!(verify(&sig, &msg, &pk), want, "{id}: LMS");
            let hsig = [&[0u8, 0, 0, 0][..], &sig].concat();
            let hpk = [&[0u8, 0, 0, 1][..], &pk].concat();
            assert_eq!(hss_verify(&hsig, &msg, &hpk), want, "{id}: HSS (L = 1)");
            if want && valid < 2 {
                lms_negatives(&id, &sig, &msg, &pk);
            }
            valid += want as usize;
            run += 1;
        }
    }
    assert_eq!(run, count);
    println!("ACVP {name}: {run} tests run, 0 not applicable");
    (run, valid)
}

#[test]
fn acvp_sigver_and_siggen() {
    let a = acvp("acvp_lms_sigver.txt", true, 8);
    let b = acvp("acvp_lms_sigver_sp800208.txt", true, 8);
    assert_eq!(a.1 + b.1, 4, "valid sigVer tests");
    assert_eq!(acvp("acvp_lms_siggen.txt", false, 20).1, 20);
    assert_eq!(acvp("acvp_lms_siggen_sp800208.txt", false, 42).1, 42);
}

#[test]
fn fuzz_mutations() {
    let (_, groups) = records("draft_fluhrer_lms_more_parm_sets_19.txt");
    let mut st: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut rnd = move || {
        st ^= st << 13;
        st ^= st >> 7;
        st ^= st << 17;
        (st >> 16) as usize
    };
    let mut n = 0;
    for t in &groups[0].1 {
        let f = |k: &str| hex::decode(get(t, k).unwrap());
        let (pk, msg, sig) = (f("pk"), f("msg"), f("sig"));
        for _ in 0..120 {
            let (mut s, mut k) = (sig.clone(), pk.clone());
            match rnd() % 6 {
                0 => {
                    for _ in 0..1 + rnd() % 4 {
                        let at = rnd() % s.len();
                        s[at] ^= (1 + rnd() % 255) as u8;
                    }
                }
                1 => {
                    let at = if rnd() % 2 == 1 {
                        8
                    } else {
                        4 + lms_type_off(&sig[4..])
                    };
                    let v = (rnd() % 40) as u32;
                    if rd32(&s, at) == v {
                        continue;
                    }
                    s = with32(&s, at, v);
                }
                2 => s.truncate(rnd() % sig.len()),
                3 => {
                    for _ in 0..1 + rnd() % 64 {
                        s.push(rnd() as u8);
                    }
                }
                4 => {
                    let at = rnd() % k.len();
                    k[at] ^= (1 + rnd() % 255) as u8;
                }
                _ => {
                    if rnd() % 2 == 1 {
                        k.truncate(rnd() % pk.len());
                    } else {
                        for _ in 0..1 + rnd() % 8 {
                            k.push(rnd() as u8);
                        }
                    }
                }
            }
            n += 1;
            assert!(!hss_verify(&s, &msg, &k), "mutation {n} accepted");
            let prefix_only = s.len() == sig.len()
                && k.len() == pk.len()
                && s[4..] == sig[4..]
                && k[4..] == pk[4..];
            if s.len() >= 4 && k.len() >= 4 && !prefix_only {
                assert!(
                    !verify(&s[4..], &msg, &k[4..]),
                    "mutation {n} accepted (LMS form)"
                );
            }
        }
    }
    assert!(n > 350);
    println!("fuzz: {n} mutated inputs, none accepted");
}
